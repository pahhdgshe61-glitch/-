"""Tests for the folder/batch decompile orchestrator."""

from __future__ import annotations

from pathlib import Path

from glitchhunter.decompile.batch import BatchResult, decompile_folder, discover_binaries


def test_discover_binaries_finds_only_recognised_suffixes(tmp_path: Path) -> None:
    (tmp_path / "app.exe").write_bytes(b"MZ\0" + b"\0" * 32)
    (tmp_path / "lib.dll").write_bytes(b"MZ\0" + b"\0" * 32)
    (tmp_path / "readme.txt").write_bytes(b"hello")
    (tmp_path / "data.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (tmp_path / "core.so").write_bytes(b"\x7fELF\x02" + b"\0" * 32)
    found = discover_binaries(tmp_path)
    names = {p.name for p in found}
    assert names == {"app.exe", "lib.dll", "core.so"}


def test_discover_binaries_recurses_into_subfolders(tmp_path: Path) -> None:
    (tmp_path / "Game.exe").write_bytes(b"MZ\0" + b"\0" * 64)
    plugins = tmp_path / "Plugins" / "x86_64"
    plugins.mkdir(parents=True)
    (plugins / "Audio.dll").write_bytes(b"MZ\0" + b"\0" * 32)
    (plugins / "Net.dll").write_bytes(b"MZ\0" + b"\0" * 32)
    managed = tmp_path / "Game_Data" / "Managed"
    managed.mkdir(parents=True)
    (managed / "Assembly-CSharp.dll").write_bytes(b"MZ\0" + b"\0" * 32)

    found = discover_binaries(tmp_path)
    assert len(found) == 4


def test_decompile_folder_returns_status_for_each_binary(tmp_path: Path) -> None:
    # We don't actually have Ghidra/jadx in the test env, so the pipeline
    # should report missing_tool / unsupported per file rather than crash.
    (tmp_path / "Game.exe").write_bytes(b"MZ\0" + b"\0" * 64)
    (tmp_path / "Plugin.dll").write_bytes(b"MZ\0" + b"\0" * 32)
    result = decompile_folder(tmp_path, tmp_path / "out", translate=False)
    assert isinstance(result, BatchResult)
    assert len(result.entries) == 2
    for e in result.entries:
        assert e.status in {"ok", "fail", "missing_tool", "unsupported"}


def test_decompile_folder_emits_summary_dict(tmp_path: Path) -> None:
    (tmp_path / "Sample.so").write_bytes(b"\x7fELF\x02" + b"\0" * 64)
    result = decompile_folder(tmp_path, tmp_path / "out", translate=False)
    summary = result.as_dict()
    assert summary["root"] == str(tmp_path)
    assert summary["output_dir"] == str(tmp_path / "out")
    assert isinstance(summary["entries"], list)
    assert isinstance(summary["by_kind"], dict)
    assert isinstance(summary["by_status"], dict)


def test_discover_binaries_respects_size_cap(tmp_path: Path) -> None:
    too_big = tmp_path / "huge.exe"
    too_big.write_bytes(b"MZ\0" + b"\0" * 8)
    found = discover_binaries(tmp_path, max_bytes=4)
    assert found == []


def test_discover_binaries_on_single_file(tmp_path: Path) -> None:
    f = tmp_path / "x.dll"
    f.write_bytes(b"MZ\0" + b"\0" * 8)
    found = discover_binaries(f)
    assert found == [f]
