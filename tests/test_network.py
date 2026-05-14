"""Tests for the network anomaly engine."""

from __future__ import annotations

import time

from glitchhunter.network.anomalies import AnomalyEngine, PacketRecord
from glitchhunter.network.monitor import consume_packets


def _packet(route: str, body: dict | None = None, src: str = "10.0.0.1") -> PacketRecord:
    return PacketRecord(
        timestamp=time.time(),
        direction="c2s",
        transport="http",
        src=src,
        dst="server",
        route=route,
        body=body,
    )


def test_replay_detected() -> None:
    eng = AnomalyEngine.from_seed({})
    packets = [_packet("/reward", {"player_id": 1, "qty": 5}) for _ in range(3)]
    consume_packets(eng, packets)
    assert any(f.kind == "replay" for f in eng.findings)


def test_rate_limit_detected() -> None:
    eng = AnomalyEngine.from_seed({})
    packets = [_packet("/action", {"i": i}) for i in range(50)]
    consume_packets(eng, packets)
    assert any(f.kind == "rate_limit_gap" for f in eng.findings)


def test_out_of_range_detected() -> None:
    eng = AnomalyEngine.from_seed({})
    consume_packets(eng, [_packet("/attack", {"damage": 9_999_999})])
    assert any(f.kind == "out_of_range" for f in eng.findings)


def test_seed_extracts_routes() -> None:
    eng = AnomalyEngine.from_seed({
        "findings": [
            {"category": "net", "tags": ["route"], "location": {"snippet": "@app.post(\"/reward\")"}},
        ]
    })
    assert "/reward" in eng.risky_routes
