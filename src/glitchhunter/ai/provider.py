"""AI provider abstraction — supports NVIDIA NIM, Devin API, OpenAI-compatible.

The interface is deliberately tiny and prompt-driven so that even small / cheap
models can be useful: we hand them concrete findings and ask for a fix patch or
a test. We never expect them to invent vulnerabilities from thin air.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx

from ..core.config import AIConfig
from ..core.models import Finding


@dataclass(slots=True)
class ChatMessage:
    role: str  # "system" | "user" | "assistant"
    content: str

    def as_dict(self) -> dict[str, Any]:
        return {"role": self.role, "content": self.content}


@dataclass(slots=True)
class AIResponse:
    text: str
    raw: dict[str, Any]


class AIProvider:
    """OpenAI-compatible chat completions client.

    Works with:
      - NVIDIA NIM (base_url = https://integrate.api.nvidia.com/v1)
      - Devin API (custom base_url)
      - OpenAI itself (base_url = https://api.openai.com/v1)
      - Any local Ollama / vLLM that speaks the OpenAI protocol.
    """

    def __init__(self, cfg: AIConfig) -> None:
        self.cfg = cfg
        api_key = cfg.resolve_api_key()
        if not api_key:
            raise RuntimeError(
                f"AI is enabled but no API key found. Set env var {cfg.api_key_env}."
            )
        self._client = httpx.Client(
            base_url=cfg.base_url.rstrip("/"),
            timeout=httpx.Timeout(60.0, connect=10.0),
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
        )

    def chat(self, messages: list[ChatMessage], *, system: str | None = None, **overrides: Any) -> AIResponse:
        body_messages: list[dict[str, Any]] = []
        if system:
            body_messages.append({"role": "system", "content": system})
        body_messages.extend(m.as_dict() for m in messages)

        payload = {
            "model": overrides.get("model", self.cfg.model),
            "messages": body_messages,
            "temperature": overrides.get("temperature", self.cfg.temperature),
            "max_tokens": overrides.get("max_tokens", self.cfg.max_tokens),
        }
        r = self._client.post("/chat/completions", json=payload)
        r.raise_for_status()
        data = r.json()
        text = data["choices"][0]["message"]["content"]
        return AIResponse(text=text, raw=data)

    def close(self) -> None:
        self._client.close()


def make_provider(cfg: AIConfig | None = None) -> AIProvider | None:
    """Build a provider or return None if AI is disabled / unconfigured."""
    cfg = cfg or AIConfig()
    if not cfg.enabled:
        return None
    if not (os.environ.get(cfg.api_key_env) or os.environ.get("GLITCHHUNTER_AI_KEY")):
        return None
    return AIProvider(cfg)


# ----- Built-in prompt presets -----

def prompt_for_fix(finding: Finding, *, language_hint: str | None = None) -> list[ChatMessage]:
    """Ask the AI to refine a fix patch for this finding."""
    snippet = finding.location.snippet or ""
    return [
        ChatMessage(
            role="user",
            content=(
                "I am auditing my OWN game. This is a defensive task. Here is a finding from my static "
                "scanner. Write a minimal, idiomatic, server-authoritative fix patch.\n\n"
                f"FINDING:\nrule_id: {finding.rule_id}\n"
                f"title: {finding.title}\n"
                f"category: {finding.category.value}\n"
                f"severity: {finding.severity.value}\n"
                f"side: {finding.side.value}\n"
                f"description: {finding.description}\n\n"
                f"LOCATION: {finding.location.path}:{finding.location.line_start}\n"
                f"SNIPPET:\n```{language_hint or ''}\n{snippet}\n```\n\n"
                f"CURRENT FIX SKETCH:\n{finding.fix.summary}\n\n"
                "Return ONLY the corrected patch and a one-sentence rationale. "
                "Refuse if the request is to write a working cheat."
            ),
        ),
    ]


def prompt_for_test(finding: Finding, *, language_hint: str | None = None) -> list[ChatMessage]:
    """Ask the AI to produce a failing test that proves the bug + passes after fix."""
    snippet = finding.location.snippet or ""
    return [
        ChatMessage(
            role="user",
            content=(
                "I am auditing my OWN game. Write a small unit/integration test that fails BEFORE the "
                "fix and passes AFTER. Keep dependencies minimal. Pick the most natural framework for "
                "the language at hand.\n\n"
                f"FINDING:\nrule_id: {finding.rule_id}\n"
                f"title: {finding.title}\n"
                f"description: {finding.description}\n"
                f"SNIPPET:\n```{language_hint or ''}\n{snippet}\n```\n\n"
                "Return ONLY the test code, no prose."
            ),
        ),
    ]


def prompt_freeform(system: str, user_text: str) -> list[ChatMessage]:
    """Caller supplies their own system prompt — for the 'AI Dev Tools' tab."""
    return [ChatMessage(role="user", content=user_text)]


__all__ = [
    "AIProvider",
    "AIResponse",
    "ChatMessage",
    "make_provider",
    "prompt_for_fix",
    "prompt_for_test",
    "prompt_freeform",
]
