"""Configuration loading for GlitchHunter.

The configuration is intentionally permissive — a brand-new user can run with
zero config and still get useful output. A project that wants finer control can
drop a `.glitchhunter.yaml` file at the project root to override anything.

Resolution order (highest priority last):
    1. defaults baked in to the dataclasses
    2. user file passed via ``--config`` / ``Config.load(...)``
    3. project file ``<target>/.glitchhunter.yaml`` (auto-discovered)
    4. CLI flags
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_NAME = "glitchhunter.yaml"
PROJECT_CONFIG_NAMES = (".glitchhunter.yaml", ".glitchhunter.yml", "glitchhunter.yaml")


@dataclass(slots=True)
class AIConfig:
    provider: str = "openai_compatible"  # openai_compatible | nvidia_nim | devin | ollama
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
    system_prompt_translate: str = (
        "You are a reverse-engineering assistant. The user owns the binary you are seeing. "
        "Given a chunk of decompiled C / .NET / Java pseudocode, produce a readable rewrite: "
        "rename variables and functions to descriptive names based on context and string literals, "
        "restore plausible types, drop redundant casts, but DO NOT invent calls or change semantics. "
        "Annotate every renamed symbol with a comment that links back to its original name."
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
    enable_replay_detection: bool = True
    enable_rate_detection: bool = True
    enable_out_of_range: bool = True
    enable_risky_route: bool = True


@dataclass(slots=True)
class DecompileConfig:
    """Configuration for the decompile pipeline.

    `enabled`       – run the decompile pass at all (off → source-only scan).
    `translate`     – run the deterministic translator on the decompiler output.
    `ai_translate`  – additionally run the AI translator after the deterministic
                      one. Requires `AIConfig.enabled` and an API key.
    `recursive`     – walk a folder of binaries (`Game.exe + Mono/*.dll …`).
    `output_dir`    – where to drop the decompiler's text output.
    `binary_globs`  – which file globs we even consider for the decompile step.
    """

    enabled: bool = True
    translate: bool = True
    ai_translate: bool = False
    recursive: bool = True
    output_dir: str = ".glitchhunter/decompiled"
    binary_globs: list[str] = field(
        default_factory=lambda: [
            "*.exe",
            "*.dll",
            "*.so",
            "*.dylib",
            "*.apk",
            "*.jar",
            "*.class",
        ]
    )


@dataclass(slots=True)
class SuppressionConfig:
    """How the scanner trims false-positives.

    `aggressive_mode`  – when True, low-confidence rules also run. Default off.
    `min_confidence`   – discard findings below this threshold (0..1).
    `ignore_marker`    – comment marker that suppresses the next non-blank line.
                         The default catches both `// glitchhunter: ignore` and
                         `# glitchhunter: ignore` and `-- glitchhunter: ignore`.
    `disabled_rules`   – list of rule IDs to silence everywhere.
    `disabled_categories` – list of category names to silence globally.
    `path_excludes`    – glob patterns; matching paths are silenced entirely.
    """

    aggressive_mode: bool = False
    min_confidence: float = 0.4
    ignore_marker: str = "glitchhunter: ignore"
    disabled_rules: list[str] = field(default_factory=list)
    disabled_categories: list[str] = field(default_factory=list)
    path_excludes: list[str] = field(default_factory=list)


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
    source_only: bool = False      # if True, skip decompile pass entirely
    binaries_path: str | None = None  # optional separate folder for compiled output
    decompile: DecompileConfig = field(default_factory=DecompileConfig)
    suppression: SuppressionConfig = field(default_factory=SuppressionConfig)


@dataclass(slots=True)
class Config:
    ai: AIConfig = field(default_factory=AIConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)
    report_dir: str = "reports"

    # ----- Loading -----

    @staticmethod
    def _merge_dict(target: dict[str, Any], source: dict[str, Any]) -> dict[str, Any]:
        for k, v in (source or {}).items():
            if isinstance(v, dict) and isinstance(target.get(k), dict):
                target[k] = Config._merge_dict(dict(target[k]), v)
            else:
                target[k] = v
        return target

    @staticmethod
    def _from_raw(raw: dict[str, Any]) -> Config:
        ai_raw = raw.get("ai") or {}
        net_raw = raw.get("network") or {}
        scan_raw = raw.get("scan") or {}
        decompile_raw = scan_raw.pop("decompile", None) or {}
        suppression_raw = scan_raw.pop("suppression", None) or {}
        return Config(
            ai=AIConfig(**ai_raw),
            network=NetworkConfig(**net_raw),
            scan=ScanConfig(
                **scan_raw,
                decompile=DecompileConfig(**decompile_raw),
                suppression=SuppressionConfig(**suppression_raw),
            ),
            report_dir=raw.get("report_dir", "reports"),
        )

    @staticmethod
    def load(path: Path | None = None) -> Config:
        if path is None:
            return Config()
        if not path.exists():
            return Config()
        raw: dict[str, Any] = yaml.safe_load(path.read_text("utf-8")) or {}
        return Config._from_raw(raw)

    @staticmethod
    def _find_project_yaml(target: Path) -> Path | None:
        """Walk up from ``target`` looking for any of ``PROJECT_CONFIG_NAMES``."""
        import contextlib

        start = target if target.is_dir() else target.parent
        with contextlib.suppress(OSError):
            start = start.resolve()
        current = start
        # bound the walk to 24 levels to avoid pathological cases
        for _ in range(24):
            for candidate in PROJECT_CONFIG_NAMES:
                project_file = current / candidate
                if project_file.exists():
                    return project_file
            if current.parent == current:
                break
            current = current.parent
        return None

    @staticmethod
    def load_with_project(target: Path, explicit: Path | None = None) -> Config:
        """Load the user-supplied config (if any) then layer the per-project file on top.

        If ``explicit`` is given, it takes precedence over any auto-discovered
        project file (the user told us what they wanted). Otherwise we walk up
        from ``target`` looking for ``.glitchhunter.yaml``.
        """
        if explicit is not None:
            return Config.load(explicit)
        cfg = Config()
        project_file = Config._find_project_yaml(target)
        if project_file is not None:
            project_raw = yaml.safe_load(project_file.read_text("utf-8")) or {}
            base = asdict(cfg)
            merged = Config._merge_dict(base, project_raw)
            return Config._from_raw(merged)
        return cfg

    # ----- Dumping -----

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def dump_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2, default=str)


__all__ = [
    "AIConfig",
    "Config",
    "DecompileConfig",
    "NetworkConfig",
    "ScanConfig",
    "SuppressionConfig",
]
