"""AI module unit tests — no real API calls."""

from __future__ import annotations

from glitchhunter.ai.provider import (
    ChatMessage,
    make_provider,
    prompt_for_fix,
    prompt_for_test,
)
from glitchhunter.core.config import AIConfig
from glitchhunter.core.models import (
    Category,
    ExploitPlan,
    Finding,
    FixPlan,
    Location,
    Severity,
    Side,
)


def _finding() -> Finding:
    return Finding(
        rule_id="t.001",
        title="t",
        description="d",
        category=Category.TRUST,
        severity=Severity.GAMEPLAY,
        side=Side.SERVER,
        location=Location(path="x.py", line_start=1, snippet="x = packet.dmg"),
        exploit=ExploitPlan(summary="exploit"),
        fix=FixPlan(summary="fix"),
    )


def test_make_provider_disabled() -> None:
    cfg = AIConfig(enabled=False)
    assert make_provider(cfg) is None


def test_prompt_for_fix_mentions_finding() -> None:
    msgs = prompt_for_fix(_finding(), language_hint="python")
    assert any("packet.dmg" in m.content for m in msgs)
    assert all(isinstance(m, ChatMessage) for m in msgs)


def test_prompt_for_test_mentions_finding() -> None:
    msgs = prompt_for_test(_finding())
    assert any("fails BEFORE" in m.content for m in msgs)
