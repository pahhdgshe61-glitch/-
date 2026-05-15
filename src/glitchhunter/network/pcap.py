"""scapy driver — optional dependency. Captures UDP/TCP frames."""

from __future__ import annotations

from ..core.config import Config
from .anomalies import AnomalyEngine
from .monitor import MonitorSummary


def start_scapy(cfg: Config, engine: AnomalyEngine) -> MonitorSummary:
    try:
        from scapy.all import IP, TCP, UDP, sniff  # type: ignore  # noqa: F401
    except ImportError as exc:
        raise ImportError("scapy not installed; install glitchhunter[network]") from exc

    summary = MonitorSummary()

    def _on(pkt) -> None:
        from .anomalies import PacketRecord

        # Best-effort decode. Real-world game protocols are custom; the goal
        # here is to expose a hook the user can replace with their own
        # decoder.
        try:
            src = pkt[IP].src
            dst = pkt[IP].dst
        except IndexError:
            return
        rec = PacketRecord(
            timestamp=pkt.time,
            direction="c2s",
            transport="udp" if UDP in pkt else "tcp",
            src=src,
            dst=dst,
            route=None,
            body=None,
            raw=bytes(pkt),
        )
        summary.packets_seen += 1
        if engine.evaluate(rec):
            summary.anomalies_seen += 1

    sniff(prn=_on, store=False)
    return summary


__all__ = ["start_scapy"]
