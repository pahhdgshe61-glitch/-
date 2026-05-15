"""Static code scanner — runs rule patterns over source files.

This is the central engine called by every other surface (CLI, GUI, batch).
Its design goal is to be:

* **fast on big trees** — files are streamed, not loaded in bulk;
* **isolated** — one bad file never kills the run;
* **deterministic** — same input ⇒ same findings regardless of run order;
* **filterable** — confidence + suppression are applied here, not at the edge,
  so every consumer sees an already-clean set.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..core.config import Config
from ..core.languages import detect_language, is_binary
from ..core.models import (
    ExploitPlan,
    Finding,
    FixPlan,
    Location,
    ScanContext,
)
from ..core.walker import iter_files
from ..rules.loader import Rule, load_all_rules
from .suppression import SuppressionEngine

_BLANK_PATTERN = re.compile(r"^\s*$")


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _line_for(text: str, offset: int) -> tuple[int, str]:
    """Return (1-based line number, snippet) for the byte offset into `text`."""
    line_no = text.count("\n", 0, offset) + 1
    line_start = text.rfind("\n", 0, offset) + 1
    line_end = text.find("\n", offset)
    if line_end == -1:
        line_end = len(text)
    return line_no, text[line_start:line_end]


def _finding_from_rule(rule: Rule, path: Path, line_no: int, snippet: str) -> Finding:
    return Finding(
        rule_id=rule.id,
        title=rule.title,
        description=rule.description,
        category=rule.category,
        severity=rule.severity,
        side=rule.side,
        location=Location(
            path=str(path),
            line_start=line_no,
            line_end=line_no,
            snippet=snippet.strip()[:400],
        ),
        exploit=ExploitPlan(
            summary=rule.exploit.summary,
            steps=list(rule.exploit.steps),
            tools=list(rule.exploit.tools),
            example_payload=rule.exploit.example_payload,
        ),
        fix=FixPlan(
            summary=rule.fix.summary,
            server_changes=list(rule.fix.server_changes),
            client_changes=list(rule.fix.client_changes),
            patch_before=rule.fix.patch_before,
            patch_after=rule.fix.patch_after,
            test_sketch=rule.fix.test_sketch,
            references=list(rule.fix.references),
        ),
        confidence=rule.confidence,
        tags=list(rule.tags),
    )


def scan_text(rules: list[Rule], path: Path, text: str, language: str | None, ctx: ScanContext) -> int:
    """Run text-applicable rules over `text`. Returns number of findings added."""
    added = 0
    applicable = [r for r in rules if r.patterns and r.applies_to_language(language)]
    for rule in applicable:
        if rule.not_patterns and any(np.search(text) for np in rule.not_patterns):
            continue
        for pat in rule.patterns:
            for m in pat.finditer(text):
                if _BLANK_PATTERN.match(m.group(0)):
                    continue
                line_no, snippet = _line_for(text, m.start())
                ctx.add(_finding_from_rule(rule, path, line_no, snippet))
                added += 1
    return added


def scan_filename(rules: list[Rule], path: Path, ctx: ScanContext) -> int:
    """Run filename-only rules (no patterns, only file_globs)."""
    added = 0
    for rule in rules:
        # filename-only rules have file_globs set and either empty patterns or
        # a single empty-string sentinel
        if not rule.file_globs:
            continue
        if rule.patterns and any(p.pattern for p in rule.patterns):
            continue
        if not rule.applies_to_filename(path.name) and not rule.applies_to_filename(str(path)):
            continue
        ctx.add(
            _finding_from_rule(
                rule,
                path,
                line_no=0,
                snippet=path.name,
            )
        )
        added += 1
    return added


def scan(target: Path, cfg: Config | None = None) -> ScanContext:
    """Run the full static + asset scan over `target`.

    After raw matching, the configured ``SuppressionEngine`` removes
    low-confidence findings, suppressed rules / categories, ignored paths
    and ``glitchhunter: ignore``-marked lines.
    """
    cfg = cfg or Config()
    rules = load_all_rules(Path(cfg.scan.rules_path) if cfg.scan.rules_path else None)
    ctx = ScanContext(target_root=target)

    for path in iter_files(target, cfg.scan):
        try:
            ctx.files_scanned += 1
            scan_filename(rules, path, ctx)
            if is_binary(path):
                continue
            lang = detect_language(path)
            if lang is None:
                continue
            ctx.languages_seen.add(lang)
            text = _read_text(path)
            if text is None:
                continue
            ctx.bytes_scanned += len(text)
            scan_text(rules, path, text, lang, ctx)
        except Exception as exc:  # noqa: BLE001 - per-file isolation
            ctx.errors.append(f"{path}: {exc!r}")

    # Apply suppression: confidence filter, rule/category disables,
    # path excludes, ignore markers.
    engine = SuppressionEngine(cfg.scan.suppression)
    ctx.findings = engine.filter(ctx.findings)

    return ctx


__all__ = ["scan", "scan_filename", "scan_text"]
