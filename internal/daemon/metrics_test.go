package daemon

import (
	"fmt"
	"testing"

	"github.com/stuinxo/dex/internal/state"
)

func TestMetricsUsesConfiguredInventory(t *testing.T) {
	tracker := NewNodeMetricsTracker(3)
	tracker.Record(ProbeNodeResult{NodeID: "removed", Healthy: true, LatencyMS: 1})
	for _, nodes := range [][]state.OutboundNode{nil, {}} {
		if got := tracker.Summaries(nodes); len(got) != 0 {
			t.Fatal("empty configured inventory returned deleted node history")
		}
	}
	nodes := []state.OutboundNode{{ID: "second", Name: "Second"}, {ID: "first", Name: "First"}}
	got := tracker.Summaries(nodes)
	if len(got) != 2 || got[0].NodeID != "second" || got[1].NodeID != "first" || got[0].SampleCount != 0 {
		t.Fatalf("configured order and zero-sample nodes not preserved: %v", got)
	}
}

func TestMetricsRetentionAndSnapshotOwnership(t *testing.T) {
	tracker := NewNodeMetricsTracker(3)
	nodes := []state.OutboundNode{{ID: "n1"}}
	for _, result := range []ProbeNodeResult{
		{NodeID: "n1", Healthy: true, LatencyMS: 999},
		{NodeID: "n1", Healthy: true, LatencyMS: 20},
		{NodeID: "n1", Healthy: true, LatencyMS: 40},
		{NodeID: "n1", Healthy: false, Error: "unavailable"},
	} {
		tracker.Record(result)
	}
	got := tracker.Summaries(nodes)[0]
	if got.SampleCount != 3 || got.SuccessCount != 2 || got.AvgLatencyMS != 30 ||
		got.MinLatencyMS != 20 || got.MaxLatencyMS != 40 || got.LossPercent != 33.3 ||
		got.LastHealthy || got.LastError != "unavailable" {
		t.Fatalf("unexpected retained summary: %+v", got)
	}
	got.Recent[0].LatencyMS = 1234
	if next := tracker.Summaries(nodes)[0]; next.Recent[0].LatencyMS != 20 {
		t.Fatal("returned history aliases tracker-owned samples")
	}
}

func BenchmarkMetricsRecord(b *testing.B) {
	for _, size := range []int{60, 1000} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			tracker := NewNodeMetricsTracker(size)
			result := ProbeNodeResult{NodeID: "node", Healthy: true, LatencyMS: 10}
			for i := 0; i < size; i++ {
				tracker.Record(result)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tracker.Record(result)
			}
		})
	}
}

func TestMetricsMultipleWraps(t *testing.T) {
	for _, size := range []int{1, 3, 60} {
		tracker := NewNodeMetricsTracker(size)
		nodes := []state.OutboundNode{{ID: "node"}}
		for i := 1; i <= size*4; i++ {
			tracker.Record(ProbeNodeResult{NodeID: "node", Healthy: true, LatencyMS: int64(i)})
			summary := tracker.Summaries(nodes)[0]
			count := i
			if count > size {
				count = size
			}
			if summary.SampleCount != count || summary.LastLatencyMS != int64(i) || summary.MinLatencyMS != int64(i-count+1) || summary.MaxLatencyMS != int64(i) {
				t.Fatalf("size=%d step=%d: %+v", size, i, summary)
			}
			recent := count
			if recent > 20 {
				recent = 20
			}
			if len(summary.Recent) != recent {
				t.Fatalf("recent length=%d", len(summary.Recent))
			}
			for j, sample := range summary.Recent {
				if sample.LatencyMS != int64(i-recent+1+j) {
					t.Fatalf("size=%d step=%d recent=%+v", size, i, summary.Recent)
				}
			}
		}
	}
}
