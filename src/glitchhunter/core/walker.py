"""File walker that respects ignore globs and size limits."""

from __future__ import annotations

import fnmatch
from collections.abc import Iterator
from pathlib import Path

from .config import ScanConfig


def iter_files(root: Path, cfg: ScanConfig) -> Iterator[Path]:
    root = root.resolve()
    if root.is_file():
        if not _is_ignored(root, root, cfg):
            yield root
        return
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if _is_ignored(p, root, cfg):
            continue
        try:
            if p.stat().st_size > cfg.max_file_bytes:
                continue
        except OSError:
            continue
        yield p


def _is_ignored(path: Path, root: Path, cfg: ScanConfig) -> bool:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    for pat in cfg.ignore_globs:
        if fnmatch.fnmatch(rel, pat):
            return True
        if fnmatch.fnmatch(path.name, pat):
            return True
    return False


__all__ = ["iter_files"]
