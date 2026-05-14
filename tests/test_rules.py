"""Test that all builtin rule packs load and have valid shape."""

from __future__ import annotations

from glitchhunter.core.models import Category, Severity, Side
from glitchhunter.rules.loader import load_builtin_rules


def test_rules_load() -> None:
    rules = load_builtin_rules()
    assert len(rules) >= 30


def test_rule_shape() -> None:
    for r in load_builtin_rules():
        assert isinstance(r.category, Category)
        assert isinstance(r.severity, Severity)
        assert isinstance(r.side, Side)
        assert r.id and r.title
        assert r.exploit.summary
        assert r.fix.summary
