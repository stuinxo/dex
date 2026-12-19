package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stuinxo/dex/internal/state"
)

func TestRproxyHealthMonitorSnapshotAndAlerts(t *testing.T) {
	config := state.RproxyCConfig{
		Enabled: true, TunnelAddress: "tunnel.example", TunnelPort: 24443,
		TunnelUUID: "test-tunnel-credential", ServerName: "sni.example",
		Mappings: []state.RproxyClientMapping{
			{ExtPort: 10001, Proto: "tcp,udp", IntIP: "::1", IntPort: 8080},
			{ExtPort: 10002, Proto: "udp", IntIP: "127.0.0.1", IntPort: 5353},
		},
	}
	var alerts []RproxyHealthCheck
	monitor := newRproxyHealthMonitor(func(check RproxyHealthCheck) { alerts = append(alerts, check) })
	var tunnelError error
	monitor.probe = func(_ context.Context, address string, config *tls.Config) error {
		switch address {
		case "tunnel.example:24443":
			if config == nil || config.ServerName != "sni.example" {
				t.Error("tunnel probe missing TLS server name")
			}
			return tunnelError
		case "[::1]:8080":
			if config != nil {
				t.Error("local mapping should use TCP")
			}
			return nil
		default:
			t.Errorf("unexpected probe address %s", address)
			return nil
		}
	}
	if monitor.Snapshot(config) != nil {
		t.Fatal("unchecked config should have no snapshot")
	}
	monitor.check(context.Background(), config)
	snapshot := monitor.Snapshot(config)
	if snapshot == nil || !snapshot.Tunnel.Online || snapshot.Tunnel.LastCheckedAt.IsZero() ||
		!snapshot.Mappings[0].Online || snapshot.Mappings[0].ExtPort != 10001 ||
		!snapshot.Mappings[1].Skipped || snapshot.Mappings[1].Online || snapshot.Mappings[1].ConsecutiveFailures != 0 {
		t.Fatalf("unexpected initial snapshot: %+v", snapshot)
	}
	snapshot.Mappings[0].Online = false
	if !monitor.Snapshot(config).Mappings[0].Online {
		t.Fatal("snapshot result aliases monitor state")
	}

	tunnelError = errors.New("timeout")
	for round := 1; round <= 5; round++ {
		monitor.check(context.Background(), config)
		tunnel := monitor.Snapshot(config).Tunnel
		if tunnel.Online || tunnel.ConsecutiveFailures != round || tunnel.LastError != "timeout" {
			t.Fatalf("unexpected failure round %d: %+v", round, tunnel)
		}
	}
	if len(alerts) != 1 || alerts[0].ConsecutiveFailures != rproxyAlertAfter {
		t.Fatalf("unexpected failure alerts: %+v", alerts)
	}
	tunnelError = nil
	monitor.check(context.Background(), config)
	tunnel := monitor.Snapshot(config).Tunnel
	if !tunnel.Online || tunnel.ConsecutiveFailures != 0 || tunnel.LastError != "" {
		t.Fatalf("unexpected recovery: %+v", tunnel)
	}

	encoded, err := json.Marshal(monitor.Snapshot(config))
	if err != nil || strings.Contains(string(encoded), config.TunnelUUID) {
		t.Fatal("health snapshot exposed tunnel credentials")
	}
	changed := config
	changed.TunnelPort++
	if monitor.Snapshot(changed) != nil {
		t.Fatal("stale snapshot visible after changing config")
	}
	changed.Enabled = false
	monitor.check(context.Background(), changed)
	if monitor.Snapshot(config) != nil {
		t.Fatal("disabling Rproxy should clear the snapshot")
	}
}

func TestRproxyAlertCooldown(t *testing.T) {
	now := time.Now()
	failure := errors.New("failed")
	var check RproxyHealthCheck
	for i := 1; i <= rproxyAlertAfter; i++ {
		if got := check.record(now, failure); got != (i == rproxyAlertAfter) {
			t.Errorf("unexpected alert at failure %d: %v", i, got)
		}
	}
	if check.record(now.Add(rproxyAlertCooldown-time.Second), failure) {
		t.Fatal("alert during cooldown")
	}
	if !check.record(now.Add(rproxyAlertCooldown), failure) {
		t.Fatal("sustained failure was not reported after cooldown")
	}
	check.record(now.Add(rproxyAlertCooldown+time.Second), nil)
	if !check.nextAlert.IsZero() || check.ConsecutiveFailures != 0 {
		t.Fatal("recovery should clear the cooldown and failure count")
	}
}

func TestRproxyProbeTCPAndTLS(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	ctx := context.Background()
	address := server.Listener.Addr().String()
	if err := probeRproxyEndpoint(ctx, address, nil); err != nil {
		t.Fatalf("local TCP probe: %v", err)
	}

	config := state.RproxyCConfig{TunnelAddress: "example.com"}
	tlsConfig, err := rproxyProbeTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeRproxyEndpoint(ctx, address, tlsConfig); err == nil {
		t.Fatal("untrusted TLS certificate was accepted")
	}
	digest := sha256.Sum256(server.Certificate().Raw)
	config.PinnedPeerCertSha256 = hex.EncodeToString(digest[:])
	tlsConfig, err = rproxyProbeTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeRproxyEndpoint(ctx, address, tlsConfig); err != nil {
		t.Fatalf("pinned TLS probe: %v", err)
	}
	config.PinnedPeerCertSha256 = strings.Repeat("0", sha256.Size*2)
	tlsConfig, err = rproxyProbeTLS(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := probeRproxyEndpoint(ctx, address, tlsConfig); err == nil || !strings.Contains(err.Error(), "pin mismatch") {
		t.Fatalf("wrong pin: %v", err)
	}
	config.PinnedPeerCertSha256 = "invalid"
	if _, err := rproxyProbeTLS(config); err == nil {
		t.Fatal("malformed pin was accepted")
	}
	config.Security = "none"
	if tlsConfig, err := rproxyProbeTLS(config); err != nil || tlsConfig != nil {
		t.Fatal("plain TCP configuration should not attempt TLS")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := probeRproxyEndpoint(cancelled, address, nil); err == nil {
		t.Fatal("cancelled probe unexpectedly succeeded")
	}
}
