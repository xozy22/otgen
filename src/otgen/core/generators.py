"""Value generators and the per-device tag store."""

from __future__ import annotations

import math
import random
import time
from dataclasses import dataclass, field
from typing import Any

from otgen.core.models import GeneratorSpec, TagSpec, TagType

_INT_RANGES = {
    TagType.INT16: (-32768, 32767),
    TagType.UINT16: (0, 65535),
    TagType.INT32: (-(2**31), 2**31 - 1),
}


def coerce(tag_type: TagType, value: Any) -> Any:
    """Convert a raw value to the representation of the tag type."""
    if tag_type == TagType.BOOL:
        return bool(value) if not isinstance(value, str) else value.lower() in ("1", "true", "on")
    if tag_type == TagType.FLOAT32:
        return float(value)
    lo, hi = _INT_RANGES[tag_type]
    return max(lo, min(hi, round(float(value))))


@dataclass
class _GenState:
    spec: GeneratorSpec
    rng: random.Random
    walk: float = 0.0
    started: float = field(default_factory=time.monotonic)

    def __post_init__(self) -> None:
        self.walk = self.spec.value if self.spec.value else (self.spec.min + self.spec.max) / 2

    def value(self, now: float, current: float) -> float:
        s = self.spec
        t = now - self.started
        mid, amp = (s.min + s.max) / 2, (s.max - s.min) / 2
        match s.type:
            case "constant" | "linked":
                return current
            case "sine":
                return mid + amp * math.sin(2 * math.pi * t / max(s.period_s, 0.001))
            case "sawtooth":
                return s.min + (s.max - s.min) * ((t % s.period_s) / max(s.period_s, 0.001))
            case "square":
                return s.max if (t % s.period_s) < s.period_s / 2 else s.min
            case "random_walk":
                self.walk = max(s.min, min(s.max, self.walk + self.rng.gauss(0, s.step)))
                return self.walk
            case "noise":
                return s.value + self.rng.gauss(0, s.stddev)
            case "counter":
                span = s.max - s.min if s.max > s.min else 65536
                return s.min + ((t * s.step) % span)
            case "step_sequence":
                if not s.sequence:
                    return current
                return s.sequence[int(t / max(s.dwell_s, 0.001)) % len(s.sequence)]
        return current


class TagStore:
    """Holds the current values of all tags of one device and advances their generators."""

    def __init__(self, tags: list[TagSpec], seed: int = 0) -> None:
        self.specs = {t.name: t for t in tags}
        rng = random.Random(seed)
        self._gens = {t.name: _GenState(t.generator, random.Random(rng.random())) for t in tags}
        self.values: dict[str, Any] = {t.name: coerce(t.type, t.generator.value) for t in tags}
        self._written_until: dict[str, float] = {}
        self.writes = 0

    def tick(self, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        for name, gen in self._gens.items():
            if self._written_until.get(name, 0) > now:
                continue
            spec = self.specs[name]
            self.values[name] = coerce(spec.type, gen.value(now, float(self.values[name])))

    def get(self, name: str) -> Any:
        return self.values.get(name)

    def set(self, name: str, value: Any, hold_s: float = 30.0) -> bool:
        spec = self.specs.get(name)
        if spec is None or not spec.writable:
            return False
        self.values[name] = coerce(spec.type, value)
        self._written_until[name] = time.monotonic() + hold_s
        self.writes += 1
        return True

    def by_address(self, protocol: str) -> dict[str, TagSpec]:
        return {t.addresses[protocol]: t for t in self.specs.values() if protocol in t.addresses}
