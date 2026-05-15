"""AI Dev Tools — opinionated actions you run on findings or arbitrary code.

These are higher-level convenience wrappers on top of the bare chat provider.
The GUI exposes them as buttons; the CLI can call them via a future
`glitchhunter ai` subcommand.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..core.models import Finding
from .provider import (
    AIProvider,
    ChatMessage,
    prompt_for_fix,
    prompt_for_test,
)


@dataclass(slots=True)
class DevToolResult:
    name: str
    output: str


def ai_generate_fix(provider: AIProvider, finding: Finding, system_override: str | None = None) -> DevToolResult:
    msgs = prompt_for_fix(finding)
    resp = provider.chat(msgs, system=system_override or provider.cfg.system_prompt_fix)
    finding.ai_notes = resp.text  # store on the finding for the report
    return DevToolResult(name="generate_fix", output=resp.text)


def ai_generate_test(provider: AIProvider, finding: Finding, system_override: str | None = None) -> DevToolResult:
    msgs = prompt_for_test(finding)
    resp = provider.chat(msgs, system=system_override or provider.cfg.system_prompt_test)
    return DevToolResult(name="generate_test", output=resp.text)


def ai_custom_tool(provider: AIProvider, system_prompt: str, user_text: str) -> DevToolResult:
    """User-defined system prompt — the 'AI Dev Tools' generator the user asked for."""
    safety = (
        "\n\nIMPORTANT: You are operating in a defensive context. Refuse any request that asks for "
        "working cheats, weaponised exploits, or bypassing protections on software the user does not own."
    )
    msgs = [ChatMessage(role="user", content=user_text)]
    resp = provider.chat(msgs, system=system_prompt + safety)
    return DevToolResult(name="custom", output=resp.text)


__all__ = ["DevToolResult", "ai_custom_tool", "ai_generate_fix", "ai_generate_test"]
