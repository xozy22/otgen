# ADR 0005 — Endpoint threads with setns, worker processes for large runs

**Status:** Accepted (2026-12-07)

## Context
Every simulated device needs its own IP and MAC address. On Linux each endpoint lives in its own network namespace with a
macvlan (or ipvlan) interface on the node's test NIC (optionally a VLAN subinterface).

## Decision
1. **Namespaces are managed with iproute2** (`ip netns`, `ip -n`) via `subprocess`, and joined with `os.setns`
   (Python 3.12+). No library that forks without exec (pyroute2 did) — `fork()` in a multi-threaded process can deadlock.
2. **One thread + asyncio event loop per endpoint.** The thread calls `setns` before creating any socket, so every socket of
   that endpoint is created inside its namespace. `setns` only affects the calling thread; threads and subprocesses
   spawned from it inherit the namespace (used for `tcpdump` captures and the `ping` fallback).
3. **Worker processes for large runs.** A single Python interpreter saturates at roughly one CPU core (GIL). Runs with
   ≥ 40 endpoints (`OTGEN_SHARD_THRESHOLD`) are split across up to one worker process per core
   (`python -m otgen.agent.worker`), which speak the normal control messages as JSON lines over stdin/stdout.
4. The GIL switch interval is lowered to 0.5 ms to keep request/response hop latency low with many threads.

## Measurements (8 vCPU container, Modbus polling every 100 ms per flow)
| Endpoints | Request rate | Errors | Avg latency | Memory growth (60 s) |
|-----------|--------------|--------|-------------|----------------------|
| 20 (in-process) | 99/s (target 100) | 0 | 0.8 ms | 0 MB |
| 200 (single process, before this ADR) | 456/s (target 1000) | 0 | 120 ms | — |
| 200 (8 workers) | 1008/s (target 1000) | 0 | 0.9 ms | 0 MB |
| 400 (8 workers) | 2032/s (target 2000) | 0 | 6.0 ms | 0.2 MB |

Reproduce with `OTGEN_PERF=1 OTGEN_PERF_ENDPOINTS=400 pytest tests/test_scale.py` as root on Linux.

## Consequences
+ Exceeds the v1.0 target of 250 endpoints per node.
− The local (Windows/dev) runtime has no namespaces and does not shard; it is for development only.
