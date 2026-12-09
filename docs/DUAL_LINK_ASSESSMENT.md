# Dual-end assessment — 2026-12-09

## Scope and outcome

The client is VM1251 (10.0.0.251), as explicitly selected by the user. No end-to-end 100x speed, efficiency or stability improvement has been achieved or proven. This batch fixes two control-plane failure-handling defects and evaluates whether transport mode changes are supported by real measurements. Existing production configuration remains unchanged.

## Implemented and verified

- SOCKS5 handshake cancellation now wakes blocked socket I/O. Cleanup joins a running cancellation callback before returning or clearing deadlines, preventing a delayed callback from invalidating a returned tunnel. Context cancellation errors are preserved.
- DDNS executes in its own serialized worker, so a slow public-IP fetch/update no longer monopolizes the failover select loop. Shutdown waits for the DDNS worker.
- On VM1251, ten repetitions of the focused Linux tests passed. Cancellation returned in about 0.048–0.147 ms; the pre-fix regression failed after waiting one second. Successful connections remained usable after their dialing context was cancelled.
- With DDNS deliberately blocked, failover dispatch still occurred in about 0.070–0.166 ms. This does not measure full failure detection, switching, service restart or end-user recovery.
- The final local full `go test -race -count=1 ./...`, `go vet ./...`, Linux/amd64 build and diff checks passed.

These Go control-plane changes do not alter the Xray forwarding core. They have not been deployed to the production daemon.

## Live speed experiment

VM1251 had near-zero idle load and about 11 MiB in the production Xray service. These idle observations cannot establish CPU usage under high traffic.

A temporary Xray process compared packet-up and stream-up using the same existing credentials and SNI, sequentially downloading a fixed 1 MiB object from speed.cloudflare.com three times per mode and route. TLS verification remained enabled. Requests were limited by time and bytes.

| Existing route | packet-up median application goodput | stream-up |
| --- | ---: | --- |
| alihk:32287 to nntl | No valid download sample | 3 timeouts |
| lax:2096 | 4.070 Mbps | 3 timeouts |
| hnn:32087 | 7.263 Mbps | 3 timeouts |

Nntl independently returned HTTP 204 for a connectivity target but timed out connecting to the download target. Thus no speed ratio can be computed for the primary route. Three small-object samples are not a bandwidth ceiling, a long-term stability measure, or a basis for comparing geographical exits fairly. No transport mode change was deployed.

A subsequent attempt used temporary loopback HTTP servers on nntl/lax/hnn to remove dependence on a third-party download host. No successful tunneled GET reached those servers; this experiment did not produce a throughput baseline. Its cause is unresolved. It was intentionally stopped; post-interruption connection-refused errors are test artifacts and excluded. All three servers reported closed and SSH exit 0. No public listening port, firewall rule, or existing server configuration was added or changed.

## Production invariants and remaining work

VM1251's state.json and generated/xray.json SHA256, active node index and dex-xray/dex-daemon/dex-mosdns PIDs stayed unchanged. All temporary benchmarking processes exited. Current live paths and previously measured connection results remain documented in the separate VM1251 end-to-end report.

Still needed before any system-wide multiplier claim: a controlled accessible throughput endpoint, comparable before/after traffic tests, upload tests, CPU-seconds per byte under load, sustained connection/disconnect rates, and fault-injection measurements of recovery time. Endpoint-only health checks still cannot establish real proxy egress health. Certificate reload error propagation was subsequently fixed; see COMPREHENSIVE_OPTIMIZATION.md. No production parameters should be changed based on invalid measurements.

## Continued bounded experiment

After the user requested continuing optimization, a restricted lax public-address endpoint produced valid measurements. Optional per-node pool tuning and its limits are documented in [XHTTP_POOL_TUNING.md](XHTTP_POOL_TUNING.md). The prior loopback attempt remains invalid and is not substituted for this later experiment. No 100x end-to-end result is established.
