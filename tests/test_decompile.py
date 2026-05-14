"""Decompile module tests."""

from __future__ import annotations

from pathlib import Path

from glitchhunter.decompile.pipeline import detect


def test_detect_pe(tmp_path: Path) -> None:
    p = tmp_path / "a.exe"
    p.write_bytes(b"MZ" + b"\x00" * 64)
    info = detect(p)
    assert info.kind == "pe"


def test_detect_elf(tmp_path: Path) -> None:
    p = tmp_path / "a.so"
    p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 32)
    info = detect(p)
    assert info.kind == "elf"
    assert info.bits == 64


def test_detect_unknown(tmp_path: Path) -> None:
    p = tmp_path / "weird.dat"
    p.write_bytes(b"nope")
    info = detect(p)
    assert info.kind == "unknown"
