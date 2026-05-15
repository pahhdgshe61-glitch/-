"""Network monitor — captures live game traffic and flags anomalies.

This is intentionally split in two:

* `monitor.py` (this file) — provides a generic `run_monitor()` entry that
  starts an mitmproxy-style HTTP capture and a scapy-based raw capture. It
  loads the static-scan findings JSON (if provided) and seeds the anomaly
  rule pack with values likely to be abused (e.g. damage > weapon.max_damage).
* `anomalies.py` — pure-Python anomaly rules that consume packet metadata and
  emit network-side findings.

The two pieces are decoupled so the GUI can run them without launching the
full `mitmproxy` if the user only wants raw traffic.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..core.config import Config
from .anomalies import AnomalyEngine, PacketRecord


@dataclass(slots=True)
class MonitorSummary:
    packets_seen: int = 0
    anomalies_seen: int = 0


def run_monitor(cfg: Config, *, seed_from: Path | None = None) -> MonitorSummary:
    """Start the live monitor. Blocking call.

    When mitmproxy / scapy aren't installed we degrade to a stub that explains
    the missing dependency rather than crashing.
    """
    seed = _load_seed(seed_from)
    engine = AnomalyEngine.from_seed(seed)

    # Try mitmproxy first; if missing, fall through to scapy-only mode.
    used = []
    try:
        from .mitm import start_mitm  # local import — optional dep

        used.append("mitm")
        return start_mitm(cfg, engine)
    except ImportError:
        pass

    try:
        from .pcap import start_scapy  # local import — optional dep

        used.append("scapy")
        return start_scapy(cfg, engine)
    except ImportError:
        pass

    raise RuntimeError(
        "Neither mitmproxy nor scapy is installed. "
        "Run `pip install glitchhunter[network]` first."
    )


def _load_seed(path: Path | None) -> dict[str, list]:
    if path is None or not Path(path).exists():
        return {}
    raw = json.loads(Path(path).read_text("utf-8"))
    return raw


def consume_packets(engine: AnomalyEngine, packets: Iterable[PacketRecord]) -> MonitorSummary:
    """Pure function that feeds an iterable of packets to the engine.

    Used by both mitm and pcap drivers, and by unit tests.
    """
    summary = MonitorSummary()
    for p in packets:
        summary.packets_seen += 1
        if engine.evaluate(p):
            summary.anomalies_seen += 1
    return summary


__all__ = ["MonitorSummary", "consume_packets", "run_monitor"]
