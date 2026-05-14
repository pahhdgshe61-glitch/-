"""Smoke tests — verify that GlitchHunter scans the demo target end-to-end."""

from __future__ import annotations

from pathlib import Path

import pytest

from glitchhunter.core.config import Config
from glitchhunter.scan.static import scan

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO = REPO_ROOT / "examples" / "vulnerable_game"


def test_demo_target_exists() -> None:
    assert DEMO.is_dir(), "examples/vulnerable_game should ship with the repo"


def test_scan_demo_produces_findings() -> None:
    cfg = Config()
    ctx = scan(DEMO, cfg)
    assert ctx.files_scanned >= 3
    assert len(ctx.findings) >= 15, f"expected many findings on the demo, got {len(ctx.findings)}"


def test_demo_has_severities_above_progression() -> None:
    cfg = Config()
    ctx = scan(DEMO, cfg)
    high = [f for f in ctx.findings if f.severity.score >= 4]
    assert high, "demo should trigger at least one gameplay/rce finding"


@pytest.mark.parametrize("category", ["trust", "econ", "secrets", "debug", "injection"])
def test_demo_triggers_each_major_category(category: str) -> None:
    cfg = Config()
    ctx = scan(DEMO, cfg)
    matched = [f for f in ctx.findings if f.category.value == category]
    assert matched, f"no rule with category={category} fired on the demo"
