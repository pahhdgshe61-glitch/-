"""Tests for project-level .glitchhunter.yaml config loading."""

from __future__ import annotations

from pathlib import Path

import yaml

from glitchhunter.core.config import Config


def _write_yaml(path: Path, data: dict) -> None:
    path.write_text(yaml.safe_dump(data), encoding="utf-8")


def test_load_with_project_uses_dot_yaml(tmp_path: Path) -> None:
    _write_yaml(
        tmp_path / ".glitchhunter.yaml",
        {
            "scan": {
                "suppression": {
                    "min_confidence": 0.85,
                    "aggressive_mode": True,
                    "disabled_rules": ["x.001", "y.002"],
                },
                "decompile": {"enabled": False, "translate": False},
            }
        },
    )
    cfg = Config.load_with_project(tmp_path)
    assert cfg.scan.suppression.min_confidence == 0.85
    assert cfg.scan.suppression.aggressive_mode is True
    assert "x.001" in cfg.scan.suppression.disabled_rules
    assert cfg.scan.decompile.enabled is False
    assert cfg.scan.decompile.translate is False


def test_load_with_project_walks_up(tmp_path: Path) -> None:
    sub = tmp_path / "client" / "src"
    sub.mkdir(parents=True)
    _write_yaml(
        tmp_path / ".glitchhunter.yaml",
        {"scan": {"suppression": {"min_confidence": 0.77}}},
    )
    cfg = Config.load_with_project(sub)
    assert cfg.scan.suppression.min_confidence == 0.77


def test_explicit_config_overrides_project(tmp_path: Path) -> None:
    _write_yaml(
        tmp_path / ".glitchhunter.yaml",
        {"scan": {"suppression": {"min_confidence": 0.1}}},
    )
    explicit = tmp_path / "explicit.yaml"
    _write_yaml(explicit, {"scan": {"suppression": {"min_confidence": 0.99}}})
    cfg = Config.load_with_project(tmp_path, explicit=explicit)
    assert cfg.scan.suppression.min_confidence == 0.99


def test_no_project_yaml_uses_defaults(tmp_path: Path) -> None:
    cfg = Config.load_with_project(tmp_path)
    # Default min_confidence is whatever the dataclass declares.
    assert 0.0 <= cfg.scan.suppression.min_confidence <= 1.0
    assert cfg.scan.decompile.enabled is True


def test_merge_dict_overrides_only_provided_keys(tmp_path: Path) -> None:
    _write_yaml(
        tmp_path / ".glitchhunter.yaml",
        {"ai": {"provider": "nvidia_nim", "model": "meta/llama3-70b"}},
    )
    cfg = Config.load_with_project(tmp_path)
    assert cfg.ai.provider == "nvidia_nim"
    assert cfg.ai.model == "meta/llama3-70b"
    # base_url stays at the default
    assert cfg.ai.base_url  # non-empty default
