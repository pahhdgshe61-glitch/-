"""HTML / JSON / Markdown report exporters."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..core.models import Finding, ScanContext


@dataclass(slots=True)
class ReportSummary:
    target: str
    generated_at: str
    files_scanned: int
    bytes_scanned: int
    languages: list[str]
    by_severity: dict[str, int]
    by_category: dict[str, int]
    by_side: dict[str, int]


def _summary_dict(s: ReportSummary) -> dict:
    return {
        "target": s.target,
        "generated_at": s.generated_at,
        "files_scanned": s.files_scanned,
        "bytes_scanned": s.bytes_scanned,
        "languages": s.languages,
        "by_severity": s.by_severity,
        "by_category": s.by_category,
        "by_side": s.by_side,
    }


def _summarize(ctx: ScanContext) -> ReportSummary:
    sev = Counter(f.severity.value for f in ctx.findings)
    cat = Counter(f.category.value for f in ctx.findings)
    side = Counter(f.side.value for f in ctx.findings)
    return ReportSummary(
        target=str(ctx.target_root),
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        files_scanned=ctx.files_scanned,
        bytes_scanned=ctx.bytes_scanned,
        languages=sorted(ctx.languages_seen),
        by_severity=dict(sev),
        by_category=dict(cat),
        by_side=dict(side),
    )


def to_json(ctx: ScanContext) -> str:
    summary = _summarize(ctx)
    out = {
        "summary": _summary_dict(summary),
        "findings": [f.as_dict() for f in _sorted(ctx.findings)],
        "errors": ctx.errors,
    }
    return json.dumps(out, indent=2, ensure_ascii=False)


def to_markdown(ctx: ScanContext) -> str:
    summary = _summarize(ctx)
    lines: list[str] = []
    lines.append(f"# GlitchHunter report — {summary.target}\n")
    lines.append(f"_Generated {summary.generated_at}_\n")
    lines.append("## Summary\n")
    lines.append(f"- Files scanned: **{summary.files_scanned}**")
    lines.append(f"- Bytes scanned: **{summary.bytes_scanned:,}**")
    lines.append(f"- Languages seen: {', '.join(summary.languages) or '—'}")
    lines.append(f"- By severity: `{summary.by_severity}`")
    lines.append(f"- By category: `{summary.by_category}`")
    lines.append(f"- By side: `{summary.by_side}`\n")
    lines.append(f"**Total findings: {len(ctx.findings)}**\n")
    for f in _sorted(ctx.findings):
        lines.append(f"## [{f.severity.value.upper()}] {f.title}")
        lines.append(f"- Rule: `{f.rule_id}` ({f.category.value} / {f.side.value}) — confidence {f.confidence:.2f}")
        lines.append(f"- Where: `{f.location.path}:{f.location.line_start}`")
        if f.location.snippet:
            lines.append("\n```")
            lines.append(f.location.snippet)
            lines.append("```\n")
        lines.append(f"\n**Description:** {f.description}\n")
        lines.append("### How it gets exploited")
        lines.append(f.exploit.summary)
        if f.exploit.steps:
            lines.append("")
            for step in f.exploit.steps:
                lines.append(f"1. {step}")
        if f.exploit.tools:
            lines.append(f"\n_Tools:_ {', '.join(f.exploit.tools)}")
        if f.exploit.example_payload:
            lines.append("\n_Example payload:_\n")
            lines.append("```")
            lines.append(f.exploit.example_payload)
            lines.append("```")
        lines.append("\n### How to fix")
        lines.append(f.fix.summary)
        for chg in f.fix.server_changes:
            lines.append(f"- (server) {chg}")
        for chg in f.fix.client_changes:
            lines.append(f"- (client) {chg}")
        if f.fix.patch_before and f.fix.patch_after:
            lines.append("\n**Before:**\n```")
            lines.append(f.fix.patch_before)
            lines.append("```\n**After:**\n```")
            lines.append(f.fix.patch_after)
            lines.append("```")
        if f.fix.test_sketch:
            lines.append("\n**Test sketch:**\n```")
            lines.append(f.fix.test_sketch)
            lines.append("```")
        if f.ai_notes:
            lines.append(f"\n_AI notes:_ {f.ai_notes}")
        lines.append("")
    if ctx.errors:
        lines.append("## Scan errors")
        for e in ctx.errors:
            lines.append(f"- {e}")
    return "\n".join(lines)


def to_html(ctx: ScanContext) -> str:
    summary = _summarize(ctx)
    env = Environment(
        loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
        autoescape=select_autoescape(["html"]),
    )
    tmpl = env.get_template("report.html.j2")
    return tmpl.render(
        summary=summary,
        findings=_sorted(ctx.findings),
        errors=ctx.errors,
    )


def write_all(ctx: ScanContext, out_dir: Path) -> dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": out_dir / "report.json",
        "markdown": out_dir / "report.md",
        "html": out_dir / "report.html",
    }
    paths["json"].write_text(to_json(ctx), encoding="utf-8")
    paths["markdown"].write_text(to_markdown(ctx), encoding="utf-8")
    paths["html"].write_text(to_html(ctx), encoding="utf-8")
    return paths


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-f.severity.score, -f.confidence, f.location.path, f.location.line_start),
    )


__all__ = ["ReportSummary", "to_html", "to_json", "to_markdown", "write_all"]
