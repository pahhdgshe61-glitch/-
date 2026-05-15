"""Tests for the suppression / false-positive engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from glitchhunter.core.config import SuppressionConfig
from glitchhunter.core.models import (
    Category,
    ExploitPlan,
    Finding,
    FixPlan,
    Location,
    Severity,
    Side,
)
from glitchhunter.scan.suppression import SuppressionEngine, has_ignore_marker


def _make_finding(*, confidence: float = 0.7, rule_id: str = "x.001", category: Category = Category.TRUST,
                   path: str = "/dev/null", line: int = 1) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="t",
        description="d",
        category=category,
        severity=Severity.GAMEPLAY,
        side=Side.SERVER,
        location=Location(path=path, line_start=line, line_end=line),
        exploit=ExploitPlan(summary="s"),
        fix=FixPlan(summary="s"),
        confidence=confidence,
    )


def test_confidence_threshold_drops_low_confidence() -> None:
    engine = SuppressionEngine(SuppressionConfig(min_confidence=0.5))
    high = _make_finding(confidence=0.9)
    low = _make_finding(confidence=0.2)
    kept = engine.filter([high, low])
    assert high in kept and low not in kept


def test_aggressive_mode_allows_low_confidence() -> None:
    engine = SuppressionEngine(SuppressionConfig(min_confidence=0.8, aggressive_mode=True))
    low = _make_finding(confidence=0.15)
    very_low = _make_finding(confidence=0.05)
    kept = engine.filter([low, very_low])
    assert low in kept
    assert very_low not in kept  # absolute floor of 0.1


def test_disabled_rule_drops_finding() -> None:
    engine = SuppressionEngine(SuppressionConfig(disabled_rules=["x.001"]))
    f1 = _make_finding(rule_id="x.001")
    f2 = _make_finding(rule_id="x.002")
    kept = engine.filter([f1, f2])
    assert f2 in kept and f1 not in kept


def test_disabled_category_drops_finding() -> None:
    engine = SuppressionEngine(SuppressionConfig(disabled_categories=["trust"]))
    f_trust = _make_finding(category=Category.TRUST)
    f_econ = _make_finding(category=Category.ECON)
    kept = engine.filter([f_trust, f_econ])
    assert f_econ in kept and f_trust not in kept


def test_path_excludes_drops_finding() -> None:
    engine = SuppressionEngine(SuppressionConfig(path_excludes=["**/tests/**", "*.spec.ts"]))
    keep = _make_finding(path="src/server.py")
    drop1 = _make_finding(path="src/tests/foo.py")
    drop2 = _make_finding(path="src/network.spec.ts")
    kept = engine.filter([keep, drop1, drop2])
    assert keep in kept
    assert drop1 not in kept
    assert drop2 not in kept


def test_ignore_marker_on_same_line(tmp_path: Path) -> None:
    src = tmp_path / "foo.py"
    src.write_text("x = unsafe_call()  # glitchhunter: ignore\nbar()\n")
    engine = SuppressionEngine(SuppressionConfig())
    f = _make_finding(path=str(src), line=1)
    kept = engine.filter([f])
    assert kept == []


def test_ignore_marker_on_line_above(tmp_path: Path) -> None:
    src = tmp_path / "foo.js"
    src.write_text("// glitchhunter: ignore\nconst x = unsafe();\n")
    engine = SuppressionEngine(SuppressionConfig())
    f = _make_finding(path=str(src), line=2)
    kept = engine.filter([f])
    assert kept == []


def test_ignore_marker_lua(tmp_path: Path) -> None:
    src = tmp_path / "foo.lua"
    src.write_text("-- glitchhunter: ignore\nlocal x = unsafe()\n")
    engine = SuppressionEngine(SuppressionConfig())
    f = _make_finding(path=str(src), line=2)
    kept = engine.filter([f])
    assert kept == []


def test_no_ignore_marker_keeps_finding(tmp_path: Path) -> None:
    src = tmp_path / "foo.py"
    src.write_text("\nx = unsafe_call()\nbar()\n")
    engine = SuppressionEngine(SuppressionConfig())
    f = _make_finding(path=str(src), line=2)
    kept = engine.filter([f])
    assert kept == [f]


def test_has_ignore_marker_helper() -> None:
    assert has_ignore_marker("// glitchhunter: ignore")
    assert has_ignore_marker("# glitchhunter: ignore for now")
    assert has_ignore_marker("-- glitchhunter: ignore")
    assert not has_ignore_marker("// safe code")


@pytest.mark.parametrize(
    "marker,line",
    [
        ("custom-skip", "x = bad()  # custom-skip"),
        ("noscan", "y = worse()  // noscan"),
    ],
)
def test_custom_ignore_marker(tmp_path: Path, marker: str, line: str) -> None:
    src = tmp_path / "x.py"
    src.write_text(line + "\n")
    engine = SuppressionEngine(SuppressionConfig(ignore_marker=marker))
    f = _make_finding(path=str(src), line=1)
    kept = engine.filter([f])
    assert kept == []
