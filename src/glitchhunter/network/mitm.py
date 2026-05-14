"""mitmproxy driver — optional dependency."""

from __future__ import annotations

from ..core.config import Config
from .anomalies import AnomalyEngine
from .monitor import MonitorSummary


def start_mitm(cfg: Config, engine: AnomalyEngine) -> MonitorSummary:
    try:
        import asyncio

        from mitmproxy import http
        from mitmproxy.options import Options
        from mitmproxy.tools.dump import DumpMaster
    except ImportError as exc:
        raise ImportError("mitmproxy not installed; install glitchhunter[network]") from exc

    summary = MonitorSummary()

    class Addon:
        def request(self, flow: http.HTTPFlow) -> None:  # noqa: D401
            from .anomalies import PacketRecord

            try:
                body = flow.request.json() if flow.request.headers.get("content-type", "").startswith("application/json") else None
            except Exception:  # noqa: BLE001
                body = None
            rec = PacketRecord(
                timestamp=flow.request.timestamp_start or 0.0,
                direction="c2s",
                transport="http",
                src=flow.client_conn.peername[0] if flow.client_conn.peername else "?",
                dst=flow.request.host,
                route=flow.request.path,
                body=body,
                raw=flow.request.raw_content,
            )
            summary.packets_seen += 1
            if engine.evaluate(rec):
                summary.anomalies_seen += 1

    async def _run() -> None:
        opts = Options(listen_host=cfg.network.listen_host, listen_port=cfg.network.mitm_port, http2=False)
        master = DumpMaster(opts, with_termlog=False, with_dumper=False)
        master.addons.add(Addon())
        await master.run()

    asyncio.run(_run())
    return summary


__all__ = ["start_mitm"]
