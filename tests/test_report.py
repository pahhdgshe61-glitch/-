"""Tests for the report exporters."""

from __future__ import annotations

import json
from pathlib import Path

from glitchhunter.core.config import Config
from glitchhunter.report.exporter import to_html, to_json, to_markdown, write_all
from glitchhunter.scan.static import scan

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO = REPO_ROOT / "examples" / "vulnerable_game"


def test_json_report_is_valid_json() -> None:
    ctx = scan(DEMO, Config())
    raw = to_json(ctx)
    data = json.loads(raw)
    assert "summary" in data
    assert "findings" in data
    assert len(data["findings"]) == len(ctx.findings)


def test_markdown_includes_titles() -> None:
    ctx = scan(DEMO, Config())
    md = to_markdown(ctx)
    for f in ctx.findings[:5]:
        assert f.title.split()[0] in md


def test_html_contains_known_strings() -> None:
    ctx = scan(DEMO, Config())
    html = to_html(ctx)
    assert "<title>GlitchHunter report" in html
    assert "How it gets exploited" in html
    assert "How to fix" in html


def test_write_all(tmp_path: Path) -> None:
    ctx = scan(DEMO, Config())
    paths = write_all(ctx, tmp_path)
    for p in paths.values():
        assert p.exists()
        assert p.stat().st_size > 0
