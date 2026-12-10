package daemon

import (
	"context"
	"github.com/stuinxo/dex/internal/state"
	"testing"
	"time"
)

func TestPriorityCutoverLatency(t *testing.T) {
	s := state.NewDefaultState(state.RoleClient)
	s.Client.FailoverEnabled = true
	s.Client.ActiveNodeID = "active"
	s.Client.Nodes = []state.OutboundNode{{ID: "active"}, {ID: "first"}, {ID: "second"}, {ID: "slow"}}
	f := &FailoverController{FailThreshold: 1, ProbeEgress: func(context.Context) bool { return false }}
	f.ProbeNode = func(ctx context.Context, n state.OutboundNode) ProbeNodeResult {
		d := map[string]time.Duration{"first": 20 * time.Millisecond, "second": time.Millisecond, "slow": 300 * time.Millisecond}[n.ID]
		select {
		case <-ctx.Done():
			return ProbeNodeResult{}
		case <-time.After(d):
			return ProbeNodeResult{Healthy: true}
		}
	}
	var chosen string
	start := time.Now()
	f.SwitchNode = func(_ context.Context, id string) error { chosen = id; t.Log("cutover", time.Since(start)); return nil }
	f.Step(context.Background(), s)
	if chosen != "first" || time.Since(start) > 200*time.Millisecond {
		t.Fatal("slow lower priority node delayed preferred backup", chosen)
	}
}

func TestCutoverFailureAndCancellation(t *testing.T) {
	s := state.NewDefaultState(state.RoleClient)
	s.Client.FailoverEnabled = true
	s.Client.ActiveNodeID = "active"
	s.Client.Nodes = []state.OutboundNode{{ID: "active"}, {ID: "first"}, {ID: "second"}}
	f := &FailoverController{FailThreshold: 1, ProbeEgress: func(context.Context) bool { return false }}
	f.ProbeNode = func(context.Context, state.OutboundNode) ProbeNodeResult { return ProbeNodeResult{Healthy: true} }
	var calls []string
	f.SwitchNode = func(_ context.Context, id string) error {
		calls = append(calls, id)
		if id == "first" {
			return context.DeadlineExceeded
		}
		return nil
	}
	f.Step(context.Background(), s)
	if len(calls) != 2 || calls[0] != "first" || calls[1] != "second" {
		t.Fatal(calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.ProbeNode = func(context.Context, state.OutboundNode) ProbeNodeResult {
		cancel()
		return ProbeNodeResult{Healthy: true}
	}
	f.Step(ctx, s)
	if len(calls) != 2 || f.allDownAlerted {
		t.Fatal("cancelled inspection triggered switch or alert")
	}
}
