"""Optional AI-assisted decompile translator.

This module is **layered on top** of the deterministic ``translator`` so that:

* the deterministic step always happens first (and is deterministic by design);
* the AI step only refines naming and adds inline annotations; it is allowed
  to suggest plausible types but it is **explicitly told not to invent calls
  or change semantics**;
* every produced answer carries a ``// === AI translation (model=...) ===``
  marker, so a reviewer can quickly tell which lines are deterministic and
  which came from a model.

The function is split so that a tiny / weak model also gets useful work done:
we slice the file into ≤120-line chunks, hand each chunk to the model with a
small fixed system prompt + the symbols the deterministic step already
renamed, and stitch the response back together. If any chunk fails, we fall
back to the deterministic output for that chunk only.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..ai.provider import AIProvider, ChatMessage
from .translator import TranslationReport, translate_text


@dataclass(slots=True)
class AITranslationResult:
    text: str
    chunks_succeeded: int
    chunks_failed: int
    deterministic_report: TranslationReport
    model: str


_MAX_CHUNK_LINES = 120


def _chunks(text: str, size: int = _MAX_CHUNK_LINES) -> list[str]:
    lines = text.splitlines(keepends=True)
    return ["".join(lines[i : i + size]) for i in range(0, len(lines), size)]


def _ai_chunk_prompt(chunk: str, hints: dict[str, str]) -> list[ChatMessage]:
    hint_lines = "\n".join(f"  {k} → {v}" for k, v in list(hints.items())[:40])
    return [
        ChatMessage(
            role="user",
            content=(
                "Rewrite the following decompiled pseudocode so that a human can read it. "
                "Rules:\n"
                "  - Do NOT add new function calls or invent control flow.\n"
                "  - Do NOT remove or alter any literal numbers, strings or branches.\n"
                "  - Prefer descriptive names for unnamed locals (`tmp_buf`, `len`, `userp`, …).\n"
                "  - Keep existing comments. If you rename something, add `// ⇐ X` "
                "    where X is the original name.\n"
                "  - Output ONLY the rewritten code. No prose, no markdown fences.\n\n"
                f"Already-applied deterministic renames:\n{hint_lines or '  (none)'}\n\n"
                "CODE:\n"
                f"{chunk}"
            ),
        ),
    ]


def ai_translate_text(provider: AIProvider, text: str) -> AITranslationResult:
    """Apply deterministic translation then ask the model to refine each chunk."""
    deterministic, report = translate_text(text)
    hints: dict[str, str] = {**report.renamed_functions, **report.renamed_globals}

    pieces: list[str] = []
    ok = 0
    fail = 0
    for chunk in _chunks(deterministic):
        try:
            resp = provider.chat(
                _ai_chunk_prompt(chunk, hints),
                system=provider.cfg.system_prompt_translate,
            )
            pieces.append(resp.text.rstrip() + "\n")
            ok += 1
        except Exception:  # noqa: BLE001 - never lose the chunk
            pieces.append(chunk)
            fail += 1

    body = "".join(pieces)
    marker = f"// === AI translation (model={provider.cfg.model}) ===\n"
    return AITranslationResult(
        text=marker + body,
        chunks_succeeded=ok,
        chunks_failed=fail,
        deterministic_report=report,
        model=provider.cfg.model,
    )


def ai_translate_file(provider: AIProvider, path: Path, *, write: bool = True) -> AITranslationResult:
    text = path.read_text(encoding="utf-8", errors="replace")
    out = ai_translate_text(provider, text)
    if write:
        target = path.with_suffix(path.suffix + ".gh.ai")
        target.write_text(out.text, encoding="utf-8")
    return out


__all__ = ["AITranslationResult", "ai_translate_file", "ai_translate_text"]
