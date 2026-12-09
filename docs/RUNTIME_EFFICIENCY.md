# Runtime efficiency and stability assessment — 2026-12-09

Baseline: 4867062723b5fcef99d28314694a2d31bbea4e8a. Changes are isolated on codex/runtime-efficiency. Prior cleanup changes in the main checkout are not included.

## Assessment

| Area | Evidence and decision |
| --- | --- |
| Node history | Record copied the entire retained slice on every full-window append. Replaced with bounded ring storage; summaries keep chronological recent samples, retained statistics and detached output. |
| Node probes | SOCKS5 ignored ProbeNodeHealth's timeout argument; its handshake could wait 10 seconds without a caller deadline. Added a shared per-node deadline across protocols and HTTP retries. |
| Cancelled batches | Workers invoked callbacks for already cancelled queued jobs. They now return ordered cancellation results without launching those callbacks. In-flight callbacks must still observe context themselves. |
| Status API | handleStatus queries some service units twice. System commands can dominate latency. Request-local deduplication is implemented and regression-tested; no measured end-to-end improvement claimed. |
| Authentication/state | getSession loads state on authenticated requests. This ensures immediate credential invalidation. A cache must preserve cross-process updates and fallback semantics before optimization is safe. No cache added. |
| Background loops | DDNS and failover share a select loop, so a slow DDNS tick delays failover. DDNS now runs in one separate serialized worker; shutdown waits for it. A blocked-DDNS regression verifies failover still dispatches and cancellation joins the worker. |
| Certificate reload | ReloadCertConsumers discards restart failures. Reporting success does not prove adoption of the new certificate. Error propagation across certificate workflows, CLI and Web is now implemented and regression-tested; see COMPREHENSIVE_OPTIMIZATION.md. |
| Proxy/DNS data plane | Xray/MosDNS and Linux networking carry proxy traffic. VM1251 completed 34 route tests (32 passed), 64 UDP/DNS requests, and a small download A/B experiment. No end-to-end 100x throughput or reliability result was established. See DUAL_LINK_ASSESSMENT.md. |

## Benchmark

Command: `go test ./internal/daemon -run '^$' -bench BenchmarkMetricsRecord -benchmem -count=3`.

Both implementations ran in the same Debian 13 PVE VM, Linux/amd64, Go 1.24.4, 2 vCPU, Xeon E5-2683 v4 host. Benchmarks warm the retained window first and measure single-node steady-state writes. Values below are medians of three runs, without the race detector.

| Window | Before ns/op | After ns/op | Time reduction factor | Before B/op | After B/op | Allocation bytes reduction factor |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 60 (default) | 1961 | 266.3 | 7.36x | 3480 | 24 | 145x |
| 1000 (nondefault stress case) | 30900 | 267.1 | 115.7x | 57368 | 24 | 2390.3x |

Allocations: 2 to 1 per operation. The remaining allocation is timestamp formatting. These results apply to Record only, not overall daemon CPU, retained memory or API throughput. Ring storage initializes per node; first-use cost is excluded. Local Apple M1 Pro measurements similarly showed about 6.8x at the default window.

## Behavioral verification

Added coverage for capacities 1, 3 and 60 across four complete windows, recent-sample ordering and lengths, cancellation of a 1000-node batch without launching probes, and an accepted but silent SOCKS5 peer constrained to a 50ms node deadline. Existing snapshot ownership, loss and latency tests remain.

The timeout regression allows up to one second wall time for scheduling, so it proves bounded completion rather than a precise 50ms latency guarantee. A timeout may return failure in cases where previous HTTP retries exceeded the configured budget; this is intentional enforcement of the per-node timeout.

Local full race suite, go vet and Linux/amd64 build passed before the final aggregation-loop simplification; daemon race tests passed again after that simplification. Final Linux full race suite and go vet passed on the final files, whose SHA256 matched the local worktree. Final benchmark smoke was 253.3 ns/op (60) and 254.3 ns/op (1000), both 24 B/op. VM 1253 was gracefully shut down and verified stopped.

No evidence establishes a system-wide 100x efficiency improvement or a 100x reliability improvement. Such claims require representative API, DNS and proxy workloads plus failure-rate and recovery-time measurements.

## Additional control-plane stability fixes

DialSOCKS5 now interrupts handshake I/O on cancellation, waits for the cancellation callback before clearing the socket deadline, returns the context error, and leaves successfully returned connections independent of later context cancellation. The original regression stayed blocked beyond one second; the fixed tests on VM1251 returned in approximately 0.048–0.147 ms. This measures cancellation handling, not proxy forwarding speed or reliability.

DDNS updates execute in one serialized worker alongside the failover loop. Ten Linux repetitions observed failover dispatch while DDNS remained blocked, with roughly 0.070–0.166 ms dispatch delay. This is scheduler dispatch time, not full failover recovery time.

Final local full race suite, go vet, and Linux/amd64 build passed with both fixes. Focused Linux tests on VM1251 passed ten repetitions. No production daemon/core binary was replaced.
