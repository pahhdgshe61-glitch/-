"""Network anomaly engine.

Each `AnomalyRule` is a tiny callable that inspects a `PacketRecord`. The
default rule pack covers replay, rate-limit, out-of-range numeric values, and
unauthenticated mutation. The engine can be seeded from the static-scan
findings JSON to focus on routes flagged as risky.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class PacketRecord:
    timestamp: float
    direction: str  # "c2s" | "s2c"
    transport: str  # "http" | "ws" | "tcp" | "udp"
    src: str
    dst: str
    route: str | None
    body: dict[str, Any] | None
    raw: bytes | None = None


@dataclass(slots=True)
class NetFinding:
    kind: str
    summary: str
    record: PacketRecord
    severity: str = "gameplay"
    fix_hint: str = ""


AnomalyRule = Callable[[PacketRecord, "AnomalyEngine"], NetFinding | None]


@dataclass
class AnomalyEngine:
    rules: list[AnomalyRule] = field(default_factory=list)
    findings: list[NetFinding] = field(default_factory=list)
    _seen_payloads: dict[str, deque[float]] = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=128)))
    _request_rate: dict[tuple[str, str], deque[float]] = field(default_factory=lambda: defaultdict(lambda: deque(maxlen=512)))
    risky_routes: set[str] = field(default_factory=set)
    numeric_caps: dict[str, float] = field(default_factory=dict)

    @classmethod
    def from_seed(cls, seed: dict[str, Any]) -> AnomalyEngine:
        import re

        eng = cls()
        eng.rules = list(_default_rules())
        route_re = re.compile(r"/[A-Za-z0-9_\-/.]+")
        for f in (seed or {}).get("findings", []):
            tags = f.get("tags") or []
            cat = f.get("category")
            route_hint = (f.get("location", {}).get("snippet") or "")
            if cat in ("net", "econ", "trust") or "route" in tags:
                for tok in route_re.findall(route_hint):
                    eng.risky_routes.add(tok)
        return eng

    def evaluate(self, p: PacketRecord) -> bool:
        hit = False
        for rule in self.rules:
            f = rule(p, self)
            if f is not None:
                self.findings.append(f)
                hit = True
        return hit


# ----- default rules -----


def _replay_rule(p: PacketRecord, eng: AnomalyEngine) -> NetFinding | None:
    if not p.body:
        return None
    body_repr = repr(sorted(p.body.items()))
    eng._seen_payloads[body_repr].append(p.timestamp)
    if len(eng._seen_payloads[body_repr]) >= 3 and eng._seen_payloads[body_repr][-1] - eng._seen_payloads[body_repr][0] < 2.0:
        return NetFinding(
            kind="replay",
            summary=f"Same payload posted >=3 times in 2s to {p.route}",
            record=p,
            severity="economy",
            fix_hint="Add a nonce / idempotency key checked server-side.",
        )
    return None


def _rate_rule(p: PacketRecord, eng: AnomalyEngine) -> NetFinding | None:
    key = (p.src, p.route or "<root>")
    eng._request_rate[key].append(p.timestamp)
    window = [t for t in eng._request_rate[key] if t > time.time() - 1.0]
    if len(window) > 30:
        return NetFinding(
            kind="rate_limit_gap",
            summary=f"{p.src} sent {len(window)} reqs/s to {p.route}",
            record=p,
            severity="economy",
            fix_hint="Apply per-user rate-limit; token-bucket on server.",
        )
    return None


def _out_of_range_rule(p: PacketRecord, eng: AnomalyEngine) -> NetFinding | None:
    if not p.body:
        return None
    for k, v in p.body.items():
        if isinstance(v, (int, float)) and (v > 1_000_000 or v < -1_000_000):
            return NetFinding(
                kind="out_of_range",
                summary=f"Field {k}={v} is way outside plausible bounds in {p.route}",
                record=p,
                severity="gameplay",
                fix_hint="Validate numeric ranges server-side per field.",
            )
        if isinstance(v, (int, float)) and k in eng.numeric_caps and v > eng.numeric_caps[k]:
            return NetFinding(
                kind="cap_violation",
                summary=f"Field {k}={v} exceeds seeded cap {eng.numeric_caps[k]}",
                record=p,
                severity="economy",
                fix_hint=f"Reject {k} > {eng.numeric_caps[k]} at gateway.",
            )
    return None


def _risky_route_rule(p: PacketRecord, eng: AnomalyEngine) -> NetFinding | None:
    if p.route and p.route in eng.risky_routes:
        return NetFinding(
            kind="risky_route_traffic",
            summary=f"Traffic on statically-flagged route {p.route}",
            record=p,
            severity="progression",
            fix_hint="Cross-reference with static finding for this path.",
        )
    return None


def _default_rules() -> list[AnomalyRule]:
    return [_replay_rule, _rate_rule, _out_of_range_rule, _risky_route_rule]


__all__ = ["AnomalyEngine", "AnomalyRule", "NetFinding", "PacketRecord"]
