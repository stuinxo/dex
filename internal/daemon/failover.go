package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stuinxo/dex/internal/render"
	"github.com/stuinxo/dex/internal/socks5out"
	"github.com/stuinxo/dex/internal/state"
)

// ProbeNodeResult reports reachability and RTT for a single OutboundNode.
type ProbeNodeResult struct {
	NodeID     string `json:"node_id"`
	Healthy    bool   `json:"healthy"`
	StatusCode int    `json:"status_code,omitempty"`
	LatencyMS  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
}

// ProbeNodeHealth tests reachability of a node by connecting TCP to node.Address:node.Port
// while enforcing TLS ServerName = node.EffectiveSNI() (fixing v2's relay IP vs SNI bug).
func ProbeNodeHealth(ctx context.Context, n state.OutboundNode, timeout time.Duration, insecureSkipVerifyForTest bool) ProbeNodeResult {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	port := n.Port
	if port <= 0 {
		port = 443
	}
	targetTCP := net.JoinHostPort(n.Address, strconv.Itoa(port))
	start := time.Now()

	switch n.Protocol {
	case "socks5":
		conn, err := socks5out.DialSOCKS5(ctx, targetTCP, n.Username, n.Password, "1.1.1.1:443")
		lat := time.Since(start).Milliseconds()
		if err != nil {
			return ProbeNodeResult{NodeID: n.ID, Healthy: false, LatencyMS: lat, Error: FormatProbeError(err)}
		}
		_ = conn.Close()
		return ProbeNodeResult{NodeID: n.ID, Healthy: true, LatencyMS: lat}

	case "vless-reality", "vmess-tcp":
		d := newDirectDialer()
		d.Timeout = timeout
		conn, err := d.DialContext(ctx, "tcp", targetTCP)
		lat := time.Since(start).Milliseconds()
		if err != nil {
			return ProbeNodeResult{NodeID: n.ID, Healthy: false, LatencyMS: lat, Error: FormatProbeError(err)}
		}
		_ = conn.Close()
		return ProbeNodeResult{NodeID: n.ID, Healthy: true, LatencyMS: lat}

	default: // vless-xhttp, vless-ws, vmess-ws (HTTPS/TLS, supports HTTP/2 & HTTP/1.1 ALPN)
		sni := n.EffectiveSNI()
		path := render.NormalizePath(n.Path, n.UUID)
		reqURL := fmt.Sprintf("https://%s%s", net.JoinHostPort(strings.Trim(sni, "[]"), strconv.Itoa(port)), path)
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			forceH2 := attempt == 0
			tr := &http.Transport{
				DisableKeepAlives: true,
				ForceAttemptHTTP2: forceH2,
				TLSClientConfig: &tls.Config{
					ServerName:         sni,
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: insecureSkipVerifyForTest,
				},
				DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
					return newDirectDialer().DialContext(dialCtx, "tcp", targetTCP)
				},
			}
			client := &http.Client{
				Transport: tr,
				Timeout:   timeout,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
			if err != nil {
				tr.CloseIdleConnections()
				return ProbeNodeResult{NodeID: n.ID, Healthy: false, Error: FormatProbeError(err)}
			}
			if (n.Protocol == "vless-ws" || n.Protocol == "vmess-ws") && strings.TrimSpace(n.WSHost) != "" {
				req.Host = strings.TrimSpace(n.WSHost)
			}
			resp, err := client.Do(req)
			tr.CloseIdleConnections()
			if err != nil {
				lastErr = err
				if attempt == 0 && isRetryableProbeErr(err) && ctx.Err() == nil {
					select {
					case <-ctx.Done():
					case <-time.After(150 * time.Millisecond):
						continue
					}
				}
				lat := time.Since(start).Milliseconds()
				return ProbeNodeResult{NodeID: n.ID, Healthy: false, LatencyMS: lat, Error: FormatProbeError(err)}
			}
			_ = resp.Body.Close()
			lat := time.Since(start).Milliseconds()
			healthy := resp.StatusCode == 200 || resp.StatusCode == 204 ||
				resp.StatusCode == 301 || resp.StatusCode == 302 ||
				resp.StatusCode == 400 || resp.StatusCode == 404
			errMsg := ""
			if !healthy {
				errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
			return ProbeNodeResult{
				NodeID:     n.ID,
				Healthy:    healthy,
				StatusCode: resp.StatusCode,
				LatencyMS:  lat,
				Error:      errMsg,
			}
		}
		return ProbeNodeResult{NodeID: n.ID, Healthy: false, LatencyMS: time.Since(start).Milliseconds(), Error: FormatProbeError(lastErr)}
	}
}

// FormatProbeError converts verbose Go network/HTTP errors into concise user-facing labels.
func FormatProbeError(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) ||
		strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded") {
		return "超时"
	}
	if errors.Is(err, context.Canceled) || strings.Contains(lower, "context canceled") {
		return "已取消"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		lower == "eof" || strings.HasSuffix(lower, ": eof") {
		return "连接断开"
	}
	if strings.Contains(lower, "connection reset") {
		return "连接重置"
	}
	if strings.Contains(lower, "connection refused") {
		return "连接被拒"
	}
	if strings.Contains(lower, "no such host") || strings.Contains(lower, "lookup ") {
		return "DNS 失败"
	}
	if strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "no route to host") {
		return "网络不可达"
	}
	if strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:") || strings.Contains(lower, "remote error:") {
		return "TLS 错误"
	}
	raw := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		raw = ue.Err.Error()
	}
	raw = strings.TrimSpace(raw)
	runes := []rune(raw)
	if len(runes) > 24 {
		return string(runes[:24]) + "..."
	}
	return raw
}

func isRetryableProbeErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return errors.Is(err, io.EOF) || strings.Contains(msg, "eof") || strings.Contains(msg, "connection reset")
}

// ProbeNodesConcurrent probes nodes with bounded concurrency while preserving input order.
func ProbeNodesConcurrent(ctx context.Context, nodes []state.OutboundNode, maxConcurrency int, fn func(context.Context, state.OutboundNode) ProbeNodeResult) []ProbeNodeResult {
	results := make([]ProbeNodeResult, len(nodes))
	if len(nodes) == 0 || fn == nil {
		return results
	}
	if maxConcurrency <= 0 {
		maxConcurrency = 6
	}
	if maxConcurrency > len(nodes) {
		maxConcurrency = len(nodes)
	}
	jobs := make(chan int, len(nodes))
	for i := range nodes {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for w := 0; w < maxConcurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := ctx.Err(); err != nil {
					results[idx] = ProbeNodeResult{NodeID: nodes[idx].ID, Error: FormatProbeError(err)}
					continue
				}
				results[idx] = fn(ctx, nodes[idx])
			}
		}()
	}
	wg.Wait()
	return results
}

// DefaultEgressProbe checks live proxy egress connectivity over HTTPS using domain targets.
func DefaultEgressProbe(ctx context.Context) bool {
	return DefaultEgressProbeWithClient(ctx, newEgressProbeHTTPClient(4*time.Second), defaultEgressProbeURLs)
}

var defaultEgressProbeURLs = []string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://cp.cloudflare.com/generate_204",
}

func newEgressProbeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// DefaultEgressProbeWithClient tests domain-based HTTPS egress reachability with strict 200/204 checks.
func DefaultEgressProbeWithClient(ctx context.Context, client *http.Client, targets []string) bool {
	if client == nil {
		client = newEgressProbeHTTPClient(4 * time.Second)
	}
	if len(targets) < 2 {
		return probeHTTPTargets(ctx, client, targets, false).OK
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Give the primary a head start, then allow one fallback worker.
	results := make(chan bool, 2)
	go func() { results <- probeSingleHTTPTarget(ctx, client, targets[0], false).OK }()
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case ok := <-results:
		if ok {
			return true
		}
		return probeHTTPTargets(ctx, client, targets[1:], false).OK
	case <-timer.C:
	}
	go func() { results <- probeHTTPTargets(ctx, client, targets[1:], false).OK }()
	for range 2 {
		select {
		case <-ctx.Done():
			return false
		case ok := <-results:
			if ok {
				return true
			}
		}
	}
	return false
}

// FailoverController implements sequential priority failover and failback.
type FailoverController struct {
	FailThreshold    int
	RecoverThreshold int
	ProbeEgress      func(ctx context.Context) bool
	ProbeNode        func(ctx context.Context, n state.OutboundNode) ProbeNodeResult
	SwitchNode       func(ctx context.Context, nodeID string) error
	OnEvent          func(ctx context.Context, ev AlertEvent)
	Metrics          *NodeMetricsTracker
	Hub              *TaskHub

	failCount          int
	recoverCounts      map[string]int
	autoSwitchedNodeID string
	allDownAlerted     bool
}

// NewFailoverController creates a FailoverController with standard 3-strike thresholds.
func NewFailoverController(hub *TaskHub, switcher func(context.Context, string) error) *FailoverController {
	return &FailoverController{
		FailThreshold:    3,
		RecoverThreshold: 3,
		ProbeEgress:      DefaultEgressProbe,
		ProbeNode: func(ctx context.Context, n state.OutboundNode) ProbeNodeResult {
			return ProbeNodeHealth(ctx, n, 4500*time.Millisecond, false)
		},
		SwitchNode:    switcher,
		Hub:           hub,
		recoverCounts: make(map[string]int),
	}
}

func (f *FailoverController) log(level, msg string) {
	if f.Hub != nil {
		f.Hub.Log(level, "failover", msg)
	}
}

func (f *FailoverController) emitEvent(ctx context.Context, st *state.State, event, severity, title, msg string) {
	if f.OnEvent == nil {
		return
	}
	f.OnEvent(ctx, AlertEvent{
		Event:     event,
		Severity:  severity,
		Host:      defaultEventHost(st),
		Title:     title,
		Message:   msg,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
}

func (f *FailoverController) probeNodeTracked(ctx context.Context, n state.OutboundNode) ProbeNodeResult {
	res := f.ProbeNode(ctx, n)
	if res.NodeID == "" {
		res.NodeID = n.ID
	}
	if f.Metrics != nil && ctx.Err() == nil {
		f.Metrics.Record(res)
	}
	return res
}

// Step runs one inspection cycle against the current state snapshot.
func (f *FailoverController) Step(ctx context.Context, st *state.State) {
	if st == nil || st.Role != state.RoleClient || !st.Client.FailoverEnabled || len(st.Client.Nodes) < 2 {
		f.failCount = 0
		f.autoSwitchedNodeID = ""
		for k := range f.recoverCounts {
			delete(f.recoverCounts, k)
		}
		return
	}

	active := st.Client.ActiveNode()
	if active == nil {
		return
	}
	if f.autoSwitchedNodeID != "" && active.ID != f.autoSwitchedNodeID {
		f.autoSwitchedNodeID = ""
	}
	// Pause automatic switching when manual Reality node is active (matches v2 ui-failover).
	if active.Protocol == "vless-reality" && f.autoSwitchedNodeID != active.ID {
		f.failCount = 0
		for k := range f.recoverCounts {
			delete(f.recoverCounts, k)
		}
		return
	}

	activeIdx := 0
	for i, n := range st.Client.Nodes {
		if n.ID == active.ID {
			activeIdx = i
			break
		}
	}

	// 1. Failback: probe higher-priority nodes (0 .. activeIdx-1) concurrently,
	// then evaluate results in strict priority order.
	if activeIdx > 0 {
		higher := st.Client.Nodes[:activeIdx]
		higherRes := ProbeNodesConcurrent(ctx, higher, 6, f.probeNodeTracked)
		for i, cand := range higher {
			if ctx.Err() != nil {
				return
			}
			if higherRes[i].Healthy {
				f.recoverCounts[cand.ID]++
				f.log("INFO", fmt.Sprintf("higher-priority node [%s] %s healthy (%d/%d)",
					cand.ID, cand.Name, f.recoverCounts[cand.ID], f.RecoverThreshold))
				if f.recoverCounts[cand.ID] >= f.RecoverThreshold {
					if err := f.SwitchNode(ctx, cand.ID); err != nil {
						f.log("ERROR", fmt.Sprintf("failback switch to %s failed: %v", cand.ID, err))
					} else {
						msg := fmt.Sprintf("FAILBACK switched active node from [%s] %s to [%s] %s", active.ID, active.Name, cand.ID, cand.Name)
						f.log("INFO", msg)
						f.emitEvent(ctx, st, "failback", "info", "DEX Node Failback", msg)
						if cand.Protocol == "vless-reality" {
							f.autoSwitchedNodeID = cand.ID
						} else {
							f.autoSwitchedNodeID = ""
						}
						f.failCount = 0
						f.allDownAlerted = false
						for k := range f.recoverCounts {
							delete(f.recoverCounts, k)
						}
						return
					}
				}
			} else {
				f.recoverCounts[cand.ID] = 0
			}
		}
	}

	// 2. Active egress health check
	egressOK := f.ProbeEgress(ctx)
	if ctx.Err() != nil {
		return
	}
	if egressOK {
		if f.failCount > 0 {
			f.log("INFO", fmt.Sprintf("active node [%s] %s egress recovered", active.ID, active.Name))
		}
		f.failCount = 0
		f.allDownAlerted = false
		return
	}

	f.failCount++
	f.log("WARN", fmt.Sprintf("active node [%s] %s egress failed (%d/%d)",
		active.ID, active.Name, f.failCount, f.FailThreshold))
	if f.failCount < f.FailThreshold {
		return
	}

	// 3. Failover to next healthy node in priority order (batched parallel probe for fast cutover)
	var backups []state.OutboundNode
	for _, cand := range st.Client.Nodes {
		if cand.ID != active.ID {
			backups = append(backups, cand)
		}
	}
	const failoverBatchSize = 4
	for start := 0; start < len(backups); start += failoverBatchSize {
		end := start + failoverBatchSize
		if end > len(backups) {
			end = len(backups)
		}
		batch := backups[start:end]
		// Consume in priority order without blocking on slower, lower-ranked peers.
		batchCtx, cancel := context.WithCancel(ctx)
		ready := make([]chan ProbeNodeResult, len(batch))
		var wg sync.WaitGroup
		for i, n := range batch {
			ready[i] = make(chan ProbeNodeResult, 1)
			wg.Add(1)
			go func() { defer wg.Done(); ready[i] <- f.probeNodeTracked(batchCtx, n) }()
		}
		for i, cand := range batch {
			res := <-ready[i]
			if ctx.Err() != nil {
				cancel()
				wg.Wait()
				return
			}
			if !res.Healthy {
				f.log("WARN", fmt.Sprintf("backup node [%s] %s unreachable", cand.ID, cand.Name))
				continue
			}
			if err := f.SwitchNode(ctx, cand.ID); err != nil {
				f.log("ERROR", fmt.Sprintf("failover switch to %s failed: %v", cand.ID, err))
				continue
			}
			cancel()
			wg.Wait()
			msg := fmt.Sprintf("FAILOVER switched active node from [%s] %s to [%s] %s", active.ID, active.Name, cand.ID, cand.Name)
			f.log("WARN", msg)
			f.emitEvent(ctx, st, "failover", "warn", "DEX Node Failover", msg)
			if cand.Protocol == "vless-reality" {
				f.autoSwitchedNodeID = cand.ID
			} else {
				f.autoSwitchedNodeID = ""
			}
			f.failCount = 0
			f.allDownAlerted = false
			for k := range f.recoverCounts {
				delete(f.recoverCounts, k)
			}
			return
		}
		cancel()
		wg.Wait()
	}
	if ctx.Err() != nil {
		return
	}
	f.log("ERROR", "all backup nodes unreachable; retaining current active node")
	if !f.allDownAlerted {
		f.allDownAlerted = true
		f.emitEvent(ctx, st, "all_down", "error", "DEX All Nodes Unreachable",
			fmt.Sprintf("active node [%s] %s and all backup nodes are unreachable", active.ID, active.Name))
	}
}
