"""Thread-safe per-second aggregation of client results and server observations."""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field

from otgen.core.models import FlowMetrics, OperationResult, ServerMetrics

MAX_SAMPLES = 2000


@dataclass
class _FlowBucket:
    sent: int = 0
    ok: int = 0
    failed: int = 0
    errors: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    by_op: dict[str, list[int]] = field(default_factory=dict)
    lat: list[float] = field(default_factory=list)
    last_error: str | None = None


@dataclass
class _ServerBucket:
    requests: int = 0
    by_op: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    by_source_op: dict[str, int] = field(default_factory=lambda: defaultdict(int))


def _pct(sorted_values: list[float], q: float) -> float:
    idx = min(len(sorted_values) - 1, max(0, round(q * (len(sorted_values) - 1))))
    return sorted_values[idx]


class MetricsCollector:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._flows: dict[tuple[str, int], _FlowBucket] = {}
        self._servers: dict[tuple[str, int], _ServerBucket] = {}

    def record(self, flow_id: str, op: str, result: OperationResult) -> None:
        ts = int(time.time())
        with self._lock:
            b = self._flows.setdefault((flow_id, ts), _FlowBucket())
            b.sent += 1
            counts = b.by_op.setdefault(op, [0, 0])
            if result.ok:
                b.ok += 1
                counts[0] += 1
                if len(b.lat) < MAX_SAMPLES:
                    b.lat.append(result.latency_ms)
            else:
                b.failed += 1
                counts[1] += 1
                b.errors[(result.error.value if result.error else "other")] += 1
                b.last_error = result.detail

    def observe(self, device_id: str, op: str, source_ip: str) -> None:
        ts = int(time.time())
        with self._lock:
            b = self._servers.setdefault((device_id, ts), _ServerBucket())
            b.requests += 1
            b.by_op[op] += 1
            b.by_source_op[f"{source_ip}|{op}"] += 1

    def flush(self, final: bool = False) -> tuple[list[FlowMetrics], list[ServerMetrics]]:
        """Return all completed one-second buckets (or all buckets when ``final``)."""
        now = int(time.time())
        flows: list[FlowMetrics] = []
        servers: list[ServerMetrics] = []
        with self._lock:
            for key in [k for k in self._flows if final or k[1] < now]:
                b = self._flows.pop(key)
                lat = sorted(b.lat)
                flows.append(
                    FlowMetrics(
                        flow_id=key[0], ts=key[1], sent=b.sent, ok=b.ok, failed=b.failed, errors=dict(b.errors),
                        by_op=b.by_op,
                        lat_avg_ms=round(sum(lat) / len(lat), 3) if lat else None,
                        lat_p50_ms=round(_pct(lat, 0.5), 3) if lat else None,
                        lat_p95_ms=round(_pct(lat, 0.95), 3) if lat else None,
                        lat_max_ms=round(lat[-1], 3) if lat else None,
                        last_error=b.last_error,
                    )
                )
            for key in [k for k in self._servers if final or k[1] < now]:
                sb = self._servers.pop(key)
                servers.append(
                    ServerMetrics(device_id=key[0], ts=key[1], requests=sb.requests, by_op=dict(sb.by_op),
                                  by_source_op=dict(sb.by_source_op))
                )
        return flows, servers
