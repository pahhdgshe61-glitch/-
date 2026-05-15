"""Batch / folder-aware decompilation.

You point this module at a folder — typically the install directory of a
shipped game which contains a primary executable plus ``Mono/`` /
``Plugins/`` / ``Managed/`` / ``x86_64/*.dll`` companions — and it does:

1. Recurse and find every recognised binary (``.exe`` / ``.dll`` / ``.so`` /
   ``.dylib`` / ``.apk`` / ``.jar`` / ``.class``) inside the size budget.
2. Group them by detected ``BinaryInfo.kind`` so we run the right tool per
   group.
3. Invoke the decompiler from ``pipeline.decompile`` per file, keeping a
   per-file status entry so a missing tool / one bad file never kills the
   whole batch.
4. Optionally run the deterministic ``translator`` over the produced
   pseudocode tree.

Returns a structured ``BatchResult`` with per-file outcomes and the aggregated
folder where the readable code lives. The output tree is laid out so the
static scanner can be re-pointed at it directly.

    <output_dir>/
        <relative_path>.decompiled/
            *.c             # decompiler output
            *.c.gh.translated  # readable rewrite (if translate=True)
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .pipeline import BinaryInfo, decompile, detect
from .translator import translate_tree

BINARY_SUFFIXES = (
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".apk",
    ".jar",
    ".class",
    ".bin",
)


@dataclass(slots=True)
class BatchEntry:
    """Result of decompiling a single binary."""

    binary: Path
    info: BinaryInfo
    out_dir: Path
    status: str  # ok | fail | missing_tool | unsupported | skipped
    tool: str
    message: str = ""
    translated_files: int = 0

    def as_dict(self) -> dict:
        return {
            "binary": str(self.binary),
            "kind": self.info.kind,
            "out_dir": str(self.out_dir),
            "status": self.status,
            "tool": self.tool,
            "message": self.message[:1000],
            "translated_files": self.translated_files,
        }


@dataclass(slots=True)
class BatchResult:
    root: Path
    output_dir: Path
    entries: list[BatchEntry] = field(default_factory=list)

    @property
    def by_kind(self) -> dict[str, int]:
        return dict(Counter(e.info.kind for e in self.entries))

    @property
    def by_status(self) -> dict[str, int]:
        return dict(Counter(e.status for e in self.entries))

    def as_dict(self) -> dict:
        return {
            "root": str(self.root),
            "output_dir": str(self.output_dir),
            "by_kind": self.by_kind,
            "by_status": self.by_status,
            "entries": [e.as_dict() for e in self.entries],
        }


# ----- Discovery -----


def discover_binaries(
    root: Path,
    *,
    extra_globs: Iterable[str] | None = None,
    max_bytes: int = 256 * 1024 * 1024,
) -> list[Path]:
    """Walk ``root`` and return every binary worth feeding to the pipeline."""
    if not root.exists():
        return []
    if root.is_file():
        return [root] if _accept(root, extra_globs, max_bytes) else []
    out: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() and _accept(path, extra_globs, max_bytes):
            out.append(path)
    return sorted(out)


def _accept(path: Path, extra_globs: Iterable[str] | None, max_bytes: int) -> bool:
    suffix = path.suffix.lower()
    if suffix in BINARY_SUFFIXES:
        try:
            return path.stat().st_size <= max_bytes
        except OSError:
            return False
    if extra_globs:
        for pat in extra_globs:
            if path.match(pat):
                try:
                    return path.stat().st_size <= max_bytes
                except OSError:
                    return False
    return False


# ----- Driving the pipeline -----


def decompile_folder(
    root: Path,
    output_dir: Path,
    *,
    translate: bool = True,
    extra_globs: Iterable[str] | None = None,
) -> BatchResult:
    """Decompile every binary found under ``root`` and, optionally, translate the result.

    Designed to keep going past any single failure. The user can re-run with a
    fresh ``output_dir`` to redo from scratch, or with the same path to skip
    already-produced trees (the per-binary subdirectories are content-addressed
    by their relative path under ``root``).
    """
    result = BatchResult(root=root, output_dir=output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for binary in discover_binaries(root, extra_globs=extra_globs):
        try:
            info = detect(binary)
        except OSError as exc:
            result.entries.append(
                BatchEntry(
                    binary=binary,
                    info=BinaryInfo(path=binary, kind="unknown", notes=str(exc)),
                    out_dir=output_dir,
                    status="fail",
                    tool="detect",
                    message=str(exc),
                )
            )
            continue

        rel = binary.relative_to(root) if root.is_dir() else Path(binary.name)
        out_dir = output_dir / (str(rel) + ".decompiled")
        out_dir.mkdir(parents=True, exist_ok=True)

        try:
            response = decompile(info, out_dir)
        except OSError as exc:
            response = {"tool": "internal", "status": "fail", "out": str(exc)}

        translated = 0
        if translate and response.get("status") == "ok":
            try:
                reports = translate_tree(out_dir, write=True)
                translated = sum(1 for r in reports.values() if r.casts_removed or r.renamed_functions)
            except Exception as exc:  # noqa: BLE001 - keep batch alive
                response.setdefault("message", "")
                response["message"] = f"{response.get('message','')}\n[translator] {exc!r}"

        result.entries.append(
            BatchEntry(
                binary=binary,
                info=info,
                out_dir=out_dir,
                status=response.get("status", "fail"),
                tool=str(response.get("tool", "?")),
                message=str(response.get("out") or response.get("message") or ""),
                translated_files=translated,
            )
        )

    return result


__all__ = [
    "BINARY_SUFFIXES",
    "BatchEntry",
    "BatchResult",
    "decompile_folder",
    "discover_binaries",
]
