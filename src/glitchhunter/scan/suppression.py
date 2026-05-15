"""False-positive suppression / confidence engine.

Sits between the rule matcher and the report:

* drops findings under the configured ``min_confidence`` threshold,
* drops findings whose rule_id or category is on the disabled list,
* drops findings whose file path matches any of the suppression globs,
* drops findings on a line whose preceding non-blank line contains the
  ``glitchhunter: ignore`` marker (or a custom one).

The engine never modifies the rule pack — it only filters the *output*. This
way, the same rules can be exercised by tests in "aggressive" mode without
losing the deterministic suppression behaviour the user enables in production.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from ..core.config import SuppressionConfig
from ..core.models import Finding

_IGNORE_VARIANTS = (
    "// glitchhunter: ignore",
    "/* glitchhunter: ignore */",
    "# glitchhunter: ignore",
    "-- glitchhunter: ignore",
    ";; glitchhunter: ignore",
)


_BLANK_RE = re.compile(r"^\s*$")


@dataclass(slots=True)
class SuppressionEngine:
    cfg: SuppressionConfig

    def filter(self, findings: Iterable[Finding]) -> list[Finding]:
        kept: list[Finding] = []
        path_cache: dict[str, str | None] = {}
        for f in findings:
            if not self._allow_by_confidence(f):
                continue
            if not self._allow_by_rule(f):
                continue
            if not self._allow_by_category(f):
                continue
            if not self._allow_by_path(f):
                continue
            if not self._allow_by_marker(f, path_cache):
                continue
            kept.append(f)
        return kept

    # ----- single-criterion checks (kept separate so each is testable) -----

    def _allow_by_confidence(self, finding: Finding) -> bool:
        threshold = self.cfg.min_confidence
        if self.cfg.aggressive_mode:
            # Aggressive: keep everything down to a very low floor.
            threshold = min(threshold, 0.1)
        return finding.confidence >= threshold

    def _allow_by_rule(self, finding: Finding) -> bool:
        return finding.rule_id not in set(self.cfg.disabled_rules or ())

    def _allow_by_category(self, finding: Finding) -> bool:
        return finding.category.value not in set(self.cfg.disabled_categories or ())

    def _allow_by_path(self, finding: Finding) -> bool:
        if not self.cfg.path_excludes:
            return True
        path = finding.location.path
        for pat in self.cfg.path_excludes:
            if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(Path(path).name, pat):
                return False
        return True

    def _allow_by_marker(self, finding: Finding, cache: dict[str, str | None]) -> bool:
        marker = (self.cfg.ignore_marker or "glitchhunter: ignore").lower()
        path = finding.location.path
        if path not in cache:
            try:
                cache[path] = Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                cache[path] = None
        text = cache[path]
        if text is None:
            return True
        lines = text.splitlines()
        line_no = finding.location.line_start
        if line_no <= 0 or line_no > len(lines):
            return True
        # Look at the current line and the previous non-blank one.
        cur = lines[line_no - 1].lower()
        if marker in cur:
            return False
        for j in range(line_no - 2, -1, -1):
            cand = lines[j]
            if _BLANK_RE.match(cand):
                continue
            if marker in cand.lower():
                return False
            break
        return True


def has_ignore_marker(line: str, marker: str = "glitchhunter: ignore") -> bool:
    """Helper for tests: does ``line`` contain any of the recognised markers?"""
    line_low = line.lower()
    if marker.lower() in line_low:
        return True
    return any(v in line_low for v in _IGNORE_VARIANTS)


__all__ = ["SuppressionEngine", "has_ignore_marker"]
