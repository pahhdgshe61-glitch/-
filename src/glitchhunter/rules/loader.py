"""Rule pack loader.

Rules are described in YAML files under `glitchhunter/rules/data/`. Each rule
gives the regex engine enough information to produce a fully-formed `Finding`
with `WHERE / HOW exploited / HOW to fix` sections.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from ..core.models import Category, ExploitPlan, FixPlan, Severity, Side


@dataclass(slots=True)
class Rule:
    id: str
    title: str
    description: str
    category: Category
    severity: Severity
    side: Side
    languages: tuple[str, ...]
    file_globs: tuple[str, ...]
    patterns: tuple[re.Pattern[str], ...]
    not_patterns: tuple[re.Pattern[str], ...]
    exploit: ExploitPlan
    fix: FixPlan
    tags: tuple[str, ...] = ()
    confidence: float = 0.7

    def applies_to_language(self, language: str | None) -> bool:
        if not self.languages or "*" in self.languages:
            return True
        return language is not None and language in self.languages

    def applies_to_filename(self, filename: str) -> bool:
        if not self.file_globs:
            return True
        from fnmatch import fnmatch

        return any(fnmatch(filename, g) for g in self.file_globs)


def _compile_patterns(items: list[str] | None) -> tuple[re.Pattern[str], ...]:
    if not items:
        return ()
    return tuple(re.compile(p, re.MULTILINE) for p in items)


def _rule_from_dict(raw: dict[str, Any]) -> Rule:
    exploit_raw = raw.get("exploit") or {}
    fix_raw = raw.get("fix") or {}
    return Rule(
        id=raw["id"],
        title=raw["title"],
        description=raw.get("description", "").strip(),
        category=Category(raw["category"]),
        severity=Severity(raw["severity"]),
        side=Side(raw.get("side", "unknown")),
        languages=tuple(raw.get("languages") or ()),
        file_globs=tuple(raw.get("file_globs") or ()),
        patterns=_compile_patterns(raw.get("patterns")),
        not_patterns=_compile_patterns(raw.get("not_patterns")),
        exploit=ExploitPlan(
            summary=(exploit_raw.get("summary") or "(see description)").strip(),
            steps=list(exploit_raw.get("steps") or []),
            tools=list(exploit_raw.get("tools") or []),
            example_payload=(exploit_raw.get("example_payload") or None),
        ),
        fix=FixPlan(
            summary=(fix_raw.get("summary") or "(see description)").strip(),
            server_changes=list(fix_raw.get("server_changes") or []),
            client_changes=list(fix_raw.get("client_changes") or []),
            patch_before=fix_raw.get("patch_before"),
            patch_after=fix_raw.get("patch_after"),
            test_sketch=fix_raw.get("test_sketch"),
            references=list(fix_raw.get("references") or []),
        ),
        tags=tuple(raw.get("tags") or ()),
        confidence=float(raw.get("confidence", 0.7)),
    )


def load_builtin_rules() -> list[Rule]:
    """Load every YAML file shipped under `glitchhunter.rules.data`."""
    rules: list[Rule] = []
    pkg = resources.files("glitchhunter.rules") / "data"
    for entry in pkg.iterdir():
        if not entry.name.endswith((".yaml", ".yml")):
            continue
        with entry.open("r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        for r in raw.get("rules", []) or []:
            rules.append(_rule_from_dict(r))
    return rules


def load_user_rules(path: Path) -> list[Rule]:
    if not path.exists():
        return []
    raw = yaml.safe_load(path.read_text("utf-8")) or {}
    return [_rule_from_dict(r) for r in raw.get("rules", []) or []]


def load_all_rules(extra: Path | None = None) -> list[Rule]:
    rules = load_builtin_rules()
    if extra is not None:
        rules.extend(load_user_rules(extra))
    return rules


__all__ = ["Rule", "load_all_rules", "load_builtin_rules", "load_user_rules"]
