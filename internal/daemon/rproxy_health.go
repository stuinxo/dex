package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/stuinxo/dex/internal/state"
)

const (
	rproxyCheckInterval = 30 * time.Second
	rproxyProbeTimeout  = 3 * time.Second
	rproxyProbeWorkers  = 8
	rproxyAlertAfter    = 3
	rproxyAlertCooldown = 5 * time.Minute
)

type RproxyHealthCheck struct {
	Address             string    `json:"address"`
	Protocol            string    `json:"protocol"`
	ExtPort             int       `json:"ext_port,omitempty"`
	Online              bool      `json:"online"`
	Skipped             bool      `json:"skipped,omitempty"`
	LatencyMS           int64     `json:"latency_ms"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	LastError           string    `json:"last_error,omitempty"`
	LastCheckedAt       time.Time `json:"last_checked_at"`

	nextAlert time.Time
}

type RproxyHealthSnapshot struct {
	Tunnel   RproxyHealthCheck   `json:"tunnel"`
	Mappings []RproxyHealthCheck `json:"mappings"`
}

type RproxyHealthMonitor struct {
	mu       sync.RWMutex
	config   state.RproxyCConfig
	snapshot *RproxyHealthSnapshot
	onAlert  func(RproxyHealthCheck)
	probe    func(context.Context, string, *tls.Config) error
}

func newRproxyHealthMonitor(onAlert func(RproxyHealthCheck)) *RproxyHealthMonitor {
	return &RproxyHealthMonitor{onAlert: onAlert, probe: probeRproxyEndpoint}
}

// Snapshot returns a copy of the latest complete round for the current client configuration.
func (m *RproxyHealthMonitor) Snapshot(config state.RproxyCConfig) *RproxyHealthSnapshot {
	if m == nil || !config.Enabled {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.snapshot == nil || !reflect.DeepEqual(config, m.config) {
		return nil
	}
	result := *m.snapshot
	result.Mappings = slices.Clone(result.Mappings)
	return &result
}

func (m *RproxyHealthMonitor) run(ctx context.Context, store *state.Store) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if st, err := store.Load(); err == nil {
				config := st.Client.RproxyC
				config.Enabled = config.Enabled && st.Role == state.RoleClient
				m.check(ctx, config)
			}
			timer.Reset(rproxyCheckInterval)
		}
	}
}

func (m *RproxyHealthMonitor) check(ctx context.Context, config state.RproxyCConfig) {
	if !config.Enabled {
		m.mu.Lock()
		m.config = state.RproxyCConfig{}
		m.snapshot = nil
		m.mu.Unlock()
		return
	}
	next := m.Snapshot(config)
	if next == nil {
		next = &RproxyHealthSnapshot{Mappings: make([]RproxyHealthCheck, len(config.Mappings))}
	}

	tlsConfig, configErr := rproxyProbeTLS(config)
	tunnel := &next.Tunnel
	tunnel.Address = state.FormatEndpoint(config.TunnelAddress, config.TunnelPort)
	tunnel.Protocol = "tls"
	if config.Security == "none" {
		tunnel.Protocol = "tcp"
	}
	runProbe := func(check *RproxyHealthCheck, tlsConfig *tls.Config, err error) bool {
		start := time.Now()
		if err == nil && !check.Skipped {
			err = m.probe(ctx, check.Address, tlsConfig)
		}
		finished := time.Now()
		if !check.Skipped {
			check.LatencyMS = finished.Sub(start).Milliseconds()
		}
		return check.record(finished.UTC(), err)
	}
	tunnelAlert := runProbe(tunnel, tlsConfig, configErr)
	mappingAlerts := make([]bool, len(config.Mappings))
	workers := min(rproxyProbeWorkers, len(config.Mappings))
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := worker; i < len(config.Mappings) && ctx.Err() == nil; i += workers {
				mapping := config.Mappings[i]
				check := &next.Mappings[i]
				check.Address = state.FormatEndpoint(mapping.IntIP, mapping.IntPort)
				check.Protocol = mapping.Proto
				check.ExtPort = mapping.ExtPort
				check.Skipped = mapping.Proto == "udp"
				mappingAlerts[i] = runProbe(check, nil, nil)
			}
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	config.Mappings = slices.Clone(config.Mappings)
	m.mu.Lock()
	m.config = config
	m.snapshot = next
	m.mu.Unlock()
	if m.onAlert != nil {
		if tunnelAlert {
			m.onAlert(*tunnel)
		}
		for i, alert := range mappingAlerts {
			if alert {
				m.onAlert(next.Mappings[i])
			}
		}
	}
}

func (c *RproxyHealthCheck) record(now time.Time, err error) bool {
	c.LastCheckedAt = now
	c.Online = err == nil && !c.Skipped
	if err == nil {
		c.LastError = ""
		c.ConsecutiveFailures = 0
		c.nextAlert = time.Time{}
		return false
	}
	c.LastError = err.Error()
	c.ConsecutiveFailures++
	if c.ConsecutiveFailures < rproxyAlertAfter || now.Before(c.nextAlert) {
		return false
	}
	c.nextAlert = now.Add(rproxyAlertCooldown)
	return true
}

func rproxyProbeTLS(config state.RproxyCConfig) (*tls.Config, error) {
	switch config.Security {
	case "none":
		return nil, nil
	case "", "tls":
	default:
		return nil, errors.New("invalid tunnel security setting")
	}
	name := strings.TrimSpace(config.ServerName)
	if name == "" {
		name = strings.Trim(config.TunnelAddress, "[]")
	}
	tlsConfig := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	if pin := strings.TrimSpace(config.PinnedPeerCertSha256); pin != "" {
		fingerprint, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
		if err != nil || len(fingerprint) != sha256.Size {
			return nil, errors.New("invalid tunnel certificate pin")
		}
		// A configured fingerprint explicitly authenticates a pinned leaf, including self-signed certificates.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 {
				digest := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if bytes.Equal(digest[:], fingerprint) {
					return nil
				}
			}
			return errors.New("tunnel certificate pin mismatch")
		}
	}
	return tlsConfig, nil
}

func probeRproxyEndpoint(ctx context.Context, address string, tlsConfig *tls.Config) error {
	ctx, cancel := context.WithTimeout(ctx, rproxyProbeTimeout)
	defer cancel()
	var dialer net.Dialer
	var conn net.Conn
	var err error
	if tlsConfig == nil {
		conn, err = dialer.DialContext(ctx, "tcp", address)
	} else {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: tlsConfig}
		conn, err = tlsDialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}
