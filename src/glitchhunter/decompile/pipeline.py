"""Decompilation pipeline — auto-detects binary type and invokes the right tool.

The actual decompilers (Ghidra, JADX, dnSpy, Il2CppDumper) are external. This
module shells out to them when present and emits a clear, actionable message
when they are not, instead of crashing.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class BinaryInfo:
    path: Path
    kind: str  # pe | elf | macho | dotnet | java_jar | java_class | android_apk | unknown
    bits: int | None = None
    notes: str = ""


def detect(path: Path) -> BinaryInfo:
    """Sniff the binary kind from magic bytes / filename."""
    try:
        head = path.read_bytes()[:32]
    except OSError as exc:
        return BinaryInfo(path=path, kind="unknown", notes=str(exc))

    name = path.name.lower()
    suffix = path.suffix.lower()

    if head.startswith(b"MZ"):
        kind = "pe"
        if b".NET" in path.read_bytes()[:4096] or suffix == ".dll" and _looks_dotnet(path):
            kind = "dotnet"
        return BinaryInfo(path=path, kind=kind)
    if head.startswith(b"\x7fELF"):
        bits = 64 if head[4] == 2 else 32
        return BinaryInfo(path=path, kind="elf", bits=bits)
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return BinaryInfo(path=path, kind="macho")
    if head.startswith(b"PK\x03\x04") and suffix == ".apk":
        return BinaryInfo(path=path, kind="android_apk")
    if head.startswith(b"PK\x03\x04") and suffix == ".jar":
        return BinaryInfo(path=path, kind="java_jar")
    if head.startswith(b"\xca\xfe\xba\xbe") and suffix == ".class":
        return BinaryInfo(path=path, kind="java_class")
    if suffix in (".so", ".dylib"):
        return BinaryInfo(path=path, kind="elf")
    return BinaryInfo(path=path, kind="unknown", notes=f"unrecognised magic {head[:8]!r} / suffix {suffix!r}; name={name}")


def _looks_dotnet(path: Path) -> bool:
    try:
        return b"BSJB" in path.read_bytes()[:8192]
    except OSError:
        return False


# ----- Tool wrappers -----

def _which(*candidates: str) -> str | None:
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
    return None


def decompile(info: BinaryInfo, out_dir: Path) -> dict[str, str]:
    """Run the right decompiler for `info`, return tool name + output path.

    Returns a dict like {"tool": "...", "status": "...", "out": "<path>"}.
    """
    out_dir.mkdir(parents=True, exist_ok=True)

    if info.kind == "dotnet":
        tool = _which("ilspycmd", "ikdasm")
        if not tool:
            return _missing(["ilspycmd (dotnet tool install -g ilspycmd)"], info)
        try:
            subprocess.run(
                [tool, "-p", str(info.path), "-o", str(out_dir)],
                check=True,
                timeout=600,
                capture_output=True,
            )
            return {"tool": tool, "status": "ok", "out": str(out_dir)}
        except subprocess.CalledProcessError as exc:
            return {"tool": tool, "status": "fail", "out": exc.stderr.decode("utf-8", "replace")[:4000]}

    if info.kind == "android_apk":
        tool = _which("jadx", "jadx-cli", "jadx.bat")
        if not tool:
            return _missing(["jadx (https://github.com/skylot/jadx)"], info)
        try:
            subprocess.run(
                [tool, "-d", str(out_dir), str(info.path)],
                check=True,
                timeout=900,
                capture_output=True,
            )
            return {"tool": tool, "status": "ok", "out": str(out_dir)}
        except subprocess.CalledProcessError as exc:
            return {"tool": tool, "status": "fail", "out": exc.stderr.decode("utf-8", "replace")[:4000]}

    if info.kind in {"pe", "elf", "macho"}:
        tool = _which("analyzeHeadless", "ghidraHeadless", "ghidra-analyzeHeadless")
        if not tool:
            return _missing(
                [
                    "Ghidra headless (analyzeHeadless on PATH) — https://ghidra-sre.org",
                    "or radare2 / rizin as a lighter alternative.",
                ],
                info,
            )
        project_dir = out_dir / "_ghidra_project"
        project_dir.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.run(
                [
                    tool,
                    str(project_dir),
                    "gh",
                    "-import",
                    str(info.path),
                    "-readOnly",
                    "-postScript",
                    "DecompileAllFunctions.java",
                    str(out_dir),
                ],
                check=True,
                timeout=1800,
                capture_output=True,
            )
            return {"tool": tool, "status": "ok", "out": str(out_dir)}
        except subprocess.CalledProcessError as exc:
            return {"tool": tool, "status": "fail", "out": exc.stderr.decode("utf-8", "replace")[:4000]}

    if info.kind in {"java_jar", "java_class"}:
        tool = _which("jadx", "cfr")
        if not tool:
            return _missing(["jadx or cfr"], info)
        try:
            subprocess.run(
                [tool, "-d", str(out_dir), str(info.path)],
                check=True,
                timeout=600,
                capture_output=True,
            )
            return {"tool": tool, "status": "ok", "out": str(out_dir)}
        except subprocess.CalledProcessError as exc:
            return {"tool": tool, "status": "fail", "out": exc.stderr.decode("utf-8", "replace")[:4000]}

    return {"tool": "none", "status": "unsupported", "out": f"Unsupported binary kind: {info.kind}"}


def _missing(hints: list[str], info: BinaryInfo) -> dict[str, str]:
    return {
        "tool": "none",
        "status": "missing_tool",
        "out": "Decompiler not found on PATH. Install one of: " + " | ".join(hints) + f". Binary kind: {info.kind}.",
    }


__all__ = ["BinaryInfo", "decompile", "detect"]
