"""Tests for the decompile-aware rule pack."""

from __future__ import annotations

import re

import pytest

from glitchhunter.core.models import Category, Severity, Side
from glitchhunter.rules.loader import load_builtin_rules


def _decompile_rules() -> list:
    return [r for r in load_builtin_rules() if r.id.startswith("decompile.")]


def test_at_least_ten_decompile_rules_are_loaded() -> None:
    rules = _decompile_rules()
    assert len(rules) >= 10, [r.id for r in rules]


def test_each_decompile_rule_has_exploit_and_fix() -> None:
    for r in _decompile_rules():
        assert r.exploit.summary.strip(), r.id
        assert r.fix.summary.strip(), r.id
        # Either explicit steps or a non-trivial summary.
        assert r.exploit.steps or len(r.exploit.summary) > 20, r.id
        # Should give at least one concrete server- or client-side change.
        assert r.fix.server_changes or r.fix.client_changes, r.id


def test_each_decompile_rule_has_valid_taxonomy() -> None:
    for r in _decompile_rules():
        assert isinstance(r.category, Category)
        assert isinstance(r.severity, Severity)
        assert isinstance(r.side, Side)
        assert 0.0 <= r.confidence <= 1.0, r.id


def test_unsafe_strcpy_rule_matches_classic_decompiler_output() -> None:
    rule = next(r for r in _decompile_rules() if r.id.endswith(".unsafe-strcpy"))
    sample = "void FUN_0040aabb(char *param_1) { strcpy(local_4, param_1); }"
    assert any(p.search(sample) for p in rule.patterns)


def test_cheat_strings_rule_matches_godmode() -> None:
    rule = next(r for r in _decompile_rules() if r.id.endswith(".cheat-strings"))
    sample = 'puts("godmode enabled"); puts("noclip");'
    assert any(p.search(sample) for p in rule.patterns)


def test_il2cpp_rule_matches_marker() -> None:
    rule = next(r for r in _decompile_rules() if r.id.endswith(".il2cpp-marker"))
    sample = "il2cpp_object_new(); FUN_004012ab((void *)global-metadata.dat);"
    assert any(p.search(sample) for p in rule.patterns)


def test_hardcoded_server_url_rule() -> None:
    rule = next(r for r in _decompile_rules() if r.id.endswith(".hardcoded-server-url"))
    sample = 'const char *url = "https://api.staging.mygame.dev/v1/players";'
    assert any(p.search(sample) for p in rule.patterns)


def test_rng_seed_rule() -> None:
    rule = next(r for r in _decompile_rules() if r.id.endswith(".fixed-rng-seed"))
    sample = "srand(time((time_t *)0x0));"
    assert any(p.search(sample) for p in rule.patterns)


@pytest.mark.parametrize("rid", [
    "decompile.001.unsafe-strcpy",
    "decompile.002.fixed-rng-seed",
    "decompile.003.cheat-strings",
    "decompile.004.jni-export",
    "decompile.005.il2cpp-marker",
    "decompile.006.hardcoded-server-url",
    "decompile.007.weak-checksum",
    "decompile.008.debugger-check",
    "decompile.009.embedded-asm",
    "decompile.010.large-stack-array",
])
def test_decompile_rule_id_exists(rid: str) -> None:
    rules = _decompile_rules()
    ids = [r.id for r in rules]
    assert rid in ids, ids


def test_decompile_rules_have_at_least_one_pattern() -> None:
    for r in _decompile_rules():
        assert r.patterns, r.id
        # And each pattern must actually compile (already done by loader).
        for p in r.patterns:
            assert isinstance(p, re.Pattern)
