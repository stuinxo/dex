package daemon

import (
	"context"
	"github.com/stuinxo/dex/internal/state"
	"testing"
	"time"
)

func TestSlowDDNSDoesNotDelayFailover(t *testing.T) {
	store := state.NewStore(t.TempDir())
	st := state.NewDefaultState(state.RoleClient)
	st.Client.Nodes = []state.OutboundNode{
		{ID: "first", Protocol: "vless-xhttp", Address: "first.example.test", Port: 443, UUID: "11111111-1111-4111-8111-111111111111"},
		{ID: "second", Protocol: "vless-xhttp", Address: "second.example.test", Port: 443, UUID: "22222222-2222-4222-8222-222222222222"},
	}
	st.Client.ActiveNodeID = "first"
	st.Client.FailoverEnabled = true
	st.Client.DDNS.Enabled = true
	st.Client.DDNS.Domain = "example.test"
	st.Client.DDNS.CFToken = "test-token"
	if err := store.Save(st); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(store, nil, NewTaskHub(10))
	runner.Exec = nil
	blocked := make(chan struct{})
	probed := make(chan time.Time, 1)
	runner.DDNS.FetchPublic4 = func(ctx context.Context) (string, error) { close(blocked); <-ctx.Done(); return "", ctx.Err() }
	runner.Failover.ProbeEgress = func(context.Context) bool { probed <- time.Now(); return true }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	failoverTicks := make(chan time.Time, 1)
	ddnsTicks := make(chan time.Time, 1)
	done := make(chan struct{})
	go func() { runner.runLoops(ctx, failoverTicks, ddnsTicks); close(done) }()
	ddnsTicks <- time.Now()
	select {
	case <-blocked:
	case <-time.After(time.Second):
		t.Fatal("DDNS did not start")
	}
	start := time.Now()
	failoverTicks <- start
	select {
	case at := <-probed:
		t.Logf("failover dispatched during blocked DDNS in %v", at.Sub(start))
	case <-time.After(time.Second):
		t.Fatal("DDNS blocked failover")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("background worker did not stop on cancellation")
	}
}
