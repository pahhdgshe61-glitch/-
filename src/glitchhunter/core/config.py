"""Configuration loading for GlitchHunter."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_NAME = "glitchhunter.yaml"


@dataclass(slots=True)
class AIConfig:
    provider: str = "openai_compatible"  # openai_compatible | nvidia_nim | devin
    base_url: str = "https://integrate.api.nvidia.com/v1"
    api_key_env: str = "GLITCHHUNTER_AI_KEY"
    model: str = "meta/llama-3.1-8b-instruct"
    temperature: float = 0.2
    max_tokens: int = 1024
    system_prompt_fix: str = (
        "You are a defensive game-security engineer. The user is auditing their own game. "
        "Given a vulnerability finding, produce a minimal, idiomatic, server-authoritative fix. "
        "Never produce working cheats or weaponised exploits. Refuse if the user asks for that."
    )
    system_prompt_test: str = (
        "You are a defensive game-security engineer. Given a vulnerability finding plus the fix, "
        "produce a small unit/integration test that fails before the fix and passes after. "
        "Keep dependencies minimal and idiomatic to the language at hand."
    )
    enabled: bool = False

    def resolve_api_key(self) -> str | None:
        return os.environ.get(self.api_key_env) or os.environ.get("GLITCHHUNTER_AI_KEY")


@dataclass(slots=True)
class NetworkConfig:
    listen_host: str = "127.0.0.1"
    mitm_port: int = 8888
    dashboard_port: int = 8765
    capture_dir: str = "captures"


@dataclass(slots=True)
class ScanConfig:
    max_file_bytes: int = 5 * 1024 * 1024
    follow_symlinks: bool = False
    ignore_globs: list[str] = field(
        default_factory=lambda: [
            "**/.git/**",
            "**/node_modules/**",
            "**/.venv/**",
            "**/__pycache__/**",
            "**/build/**",
            "**/dist/**",
            "**/.idea/**",
            "**/.vscode/**",
            "**/.glitchhunter/**",
        ]
    )
    rules_path: str | None = None  # extra user-defined rule pack


@dataclass(slots=True)
class Config:
    ai: AIConfig = field(default_factory=AIConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    report_dir: str = "reports"

    @staticmethod
    def load(path: Path | None = None) -> Config:
        if path is None:
            return Config()
        if not path.exists():
            return Config()
        raw: dict[str, Any] = yaml.safe_load(path.read_text("utf-8")) or {}
        return Config(
            ai=AIConfig(**(raw.get("ai") or {})),
            network=NetworkConfig(**(raw.get("network") or {})),
            scan=ScanConfig(**(raw.get("scan") or {})),
            report_dir=raw.get("report_dir", "reports"),
        )

    def dump_json(self) -> str:
        out = {
            "ai": self.ai.__dict__,
            "network": self.network.__dict__,
            "scan": self.scan.__dict__,
            "report_dir": self.report_dir,
        }
        return json.dumps(out, indent=2, default=str)


__all__ = ["AIConfig", "Config", "NetworkConfig", "ScanConfig"]
