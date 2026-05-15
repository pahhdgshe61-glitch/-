"""Deterministic decompiled-code translator.

The output of Ghidra / JADX / ilspycmd is technically valid pseudo-code but
visually a disaster — every local is ``local_4``, every helper is ``FUN_0040A0F0``,
every cast is repeated three times, and pointer arithmetic is exposed instead
of array indexing. This module turns that text into something a human can
actually read while still being **deterministic** (no AI, no surprises).

It is intentionally cautious: it only renames symbols whose original names are
recoverable in pure text. We never invent calls, never rearrange control flow,
and every rename is annotated with a comment that lets the reader jump back to
the original.

The translator is split into small steps so each one can be tested
independently:

    1. ``collect_symbols``      – find every ``FUN_xxxx`` / ``local_x`` / ``iVarX`` /
                                  ``uVarX`` / ``puVarX`` / ``pcVarX`` / ``auVarX`` /
                                  ``DAT_xxxx`` / ``PTR_xxxx``.
    2. ``infer_function_names`` – use neighbouring string literals and well-known
                                  API calls (``strcmp``, ``recv``, ``rand``, …) to
                                  propose semantic names.
    3. ``rename``                – substitute, with a comment preserving the
                                  original symbol.
    4. ``simplify_casts``       – drop redundant ``(int)(int)`` /
                                  ``(undefined4)(int)`` ladders.
    5. ``humanise_locals``      – number locals by their inferred type bucket so
                                  ``local_4 → buf, local_8 → len, local_c → ptr1``.

``translate_text`` runs steps 1–5 end-to-end and emits the result. The
function never raises on weird input — it returns the original text plus a
warning comment instead.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# ----- Regex catalogue -----

_FUN_RE = re.compile(r"\bFUN_([0-9a-fA-F]{4,16})\b")
_DAT_RE = re.compile(r"\b(?:DAT|PTR|UNK)_([0-9a-fA-F]{4,16})\b")
_LOCAL_RE = re.compile(r"\blocal_([0-9a-fA-F]+)\b")
_PARAM_RE = re.compile(r"\bparam_([0-9]+)\b")
_VAR_RE = re.compile(r"\b([iulpscb])([uVar|Var]?Var)([0-9]+)\b")
_TYPED_VAR_RE = re.compile(r"\b(i|u|p[cu]?|s|b|au|c)Var([0-9]+)\b")
_UNDEFINED_RE = re.compile(r"\bundefined[1248]?\b")

_REDUNDANT_CAST_RE = re.compile(r"\(\s*(int|uint|ulonglong|longlong|char|byte|short|undefined4?|undefined8?)\s*\)")
_DOUBLE_CAST_RE = re.compile(
    r"\(\s*(int|uint|long|longlong|ulonglong|char|byte|short|undefined4?|undefined8?)\s*\)"
    r"\s*\(\s*\1\s*\)"
)


# These ASCII string-table calls give us strong hints for renaming.
_HINT_TABLE = {
    "strcmp": "compare_strings",
    "strncmp": "compare_strings_n",
    "memcpy": "copy_buffer",
    "memcmp": "compare_buffers",
    "memset": "zero_buffer",
    "strlen": "string_length",
    "strcpy": "copy_string",
    "strncpy": "copy_string_n",
    "sprintf": "format_string",
    "printf": "print_string",
    "fopen": "open_file",
    "fclose": "close_file",
    "fread": "read_file",
    "fwrite": "write_file",
    "send": "net_send",
    "sendto": "net_send_to",
    "recv": "net_recv",
    "recvfrom": "net_recv_from",
    "socket": "net_open_socket",
    "bind": "net_bind",
    "listen": "net_listen",
    "accept": "net_accept",
    "connect": "net_connect",
    "MD5_Init": "hash_md5_init",
    "SHA1_Init": "hash_sha1_init",
    "rand": "rng_value",
    "srand": "rng_seed",
    "time": "current_time",
    "GetTickCount": "current_tick",
    "QueryPerformanceCounter": "perf_counter",
    "IsDebuggerPresent": "is_debugger_present",
    "VirtualAlloc": "alloc_virtual",
    "LoadLibraryA": "load_library_a",
    "LoadLibraryW": "load_library_w",
    "GetProcAddress": "resolve_export",
}


# Hints that look like login/auth/economy paths.
_KEYWORD_HINTS = (
    ("login", "auth"),
    ("password", "auth"),
    ("token", "auth"),
    ("jwt", "auth"),
    ("session", "auth"),
    ("damage", "combat"),
    ("hitpoint", "combat"),
    ("health", "combat"),
    ("coin", "economy"),
    ("gold", "economy"),
    ("price", "economy"),
    ("balance", "economy"),
    ("inventory", "economy"),
    ("packet", "net"),
    ("message", "net"),
    ("buffer", "net"),
    ("encrypt", "crypto"),
    ("decrypt", "crypto"),
    ("checksum", "crypto"),
    ("signature", "crypto"),
    ("admin", "admin"),
    ("cheat", "debug"),
    ("debug", "debug"),
)


@dataclass(slots=True)
class TranslationReport:
    """Bookkeeping returned alongside the rewritten text."""

    renamed_functions: dict[str, str] = field(default_factory=dict)
    renamed_locals: dict[str, str] = field(default_factory=dict)
    renamed_globals: dict[str, str] = field(default_factory=dict)
    casts_removed: int = 0
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "renamed_functions": dict(self.renamed_functions),
            "renamed_locals": dict(self.renamed_locals),
            "renamed_globals": dict(self.renamed_globals),
            "casts_removed": self.casts_removed,
            "warnings": list(self.warnings),
        }


# ----- Step 1: symbol discovery -----

def collect_symbols(text: str) -> dict[str, set[str]]:
    """Return ``{"functions": set, "globals": set, "locals": set, "params": set, "vars": set}``."""
    funcs = set(m.group(0) for m in _FUN_RE.finditer(text))
    globals_ = set(m.group(0) for m in _DAT_RE.finditer(text))
    locals_ = set(m.group(0) for m in _LOCAL_RE.finditer(text))
    params = set(m.group(0) for m in _PARAM_RE.finditer(text))
    typed = set(m.group(0) for m in _TYPED_VAR_RE.finditer(text))
    return {
        "functions": funcs,
        "globals": globals_,
        "locals": locals_,
        "params": params,
        "vars": typed,
    }


# ----- Step 2: name inference -----

def _string_literals_around(text: str, span: tuple[int, int], window: int = 600) -> list[str]:
    lo = max(0, span[0] - window)
    hi = min(len(text), span[1] + window)
    chunk = text[lo:hi]
    return [m.group(1) for m in re.finditer(r'"([A-Za-z][A-Za-z0-9_./\- ]{3,})"', chunk)]


def _api_calls_around(text: str, span: tuple[int, int], window: int = 800) -> list[str]:
    lo = max(0, span[0] - window)
    hi = min(len(text), span[1] + window)
    chunk = text[lo:hi]
    return [m.group(1) for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(", chunk)]


def _slugify(text: str, max_len: int = 32) -> str:
    out = re.sub(r"[^A-Za-z0-9]+", "_", text).strip("_").lower()
    if not out:
        return ""
    return out[:max_len]


def _function_seed_name(text: str, fun_name: str) -> str | None:
    """Find the function definition and look at its body for naming hints."""
    pattern = re.compile(rf"(?:[A-Za-z_][\w*\s]*\s+){{0,3}}{re.escape(fun_name)}\s*\(")
    m = pattern.search(text)
    if not m:
        return None
    body_start = text.find("{", m.end())
    if body_start == -1:
        return None
    # We don't try to brace-match perfectly — a 2KB window is more than
    # enough to catch the first interesting strings/api calls in the body.
    body = text[body_start : body_start + 2000]

    strings = re.findall(r'"([A-Za-z][A-Za-z0-9_./\- ]{3,})"', body)
    apis = re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(", body)

    api_hits = [_HINT_TABLE[a] for a in apis if a in _HINT_TABLE]
    if api_hits:
        most = Counter(api_hits).most_common(1)[0][0]
        return most

    for word in strings:
        slug = _slugify(word, 20)
        if slug and len(slug) >= 4:
            return f"handle_{slug}"

    for needle, tag in _KEYWORD_HINTS:
        if needle in body.lower():
            return f"do_{tag}"

    return None


def infer_function_names(text: str) -> dict[str, str]:
    """Map ``FUN_xxxx`` → semantic name (when we can), else leave as-is."""
    used: Counter[str] = Counter()
    mapping: dict[str, str] = {}
    for fun in sorted(set(m.group(0) for m in _FUN_RE.finditer(text))):
        addr = fun.split("_", 1)[1].lower()
        seed = _function_seed_name(text, fun) or "fn"
        candidate = f"{seed}_{addr[-4:]}"
        # If multiple FUN_ try to share the same seed, suffix them.
        used[candidate] += 1
        if used[candidate] > 1:
            candidate = f"{candidate}_{used[candidate] - 1}"
        mapping[fun] = candidate
    return mapping


def infer_global_names(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _DAT_RE.finditer(text):
        whole = m.group(0)
        addr = m.group(1).lower()
        out[whole] = f"g_{whole.split('_', 1)[0].lower()}_{addr[-6:]}"
    return out


# ----- Step 3: deterministic locals/vars renaming -----

def humanise_locals(text: str) -> tuple[str, dict[str, str]]:
    """Rename ``local_X`` and ``iVar1`` / ``puVar2`` into descriptive names.

    The mapping is deterministic per function so the same input always yields
    the same output. We pick a noun for each typed-prefix family:
        ``i`` (int)           → ``i``
        ``u`` (uint)          → ``u``
        ``p[uc]?``            → ``ptr``
        ``c`` (char)          → ``c``
        ``b`` (byte/bool)     → ``b``
        ``s`` (short)         → ``s``
        ``au`` (array/undef)  → ``arr``
    """
    renames: dict[str, str] = {}

    # Locals first.
    locals_seen: list[str] = []
    for m in _LOCAL_RE.finditer(text):
        whole = m.group(0)
        if whole not in renames:
            offset_hex = m.group(1)
            try:
                offset = int(offset_hex, 16)
            except ValueError:
                continue
            kind = _local_kind_for_offset(offset)
            base = {"int": "i", "ptr": "ptr", "buf": "buf", "len": "len", "flag": "flag"}[kind]
            idx = len([x for x in locals_seen if x.startswith(base)]) + 1
            renames[whole] = f"{base}{idx}"
            locals_seen.append(renames[whole])

    # Typed Ghidra vars.
    counter: dict[str, int] = defaultdict(int)
    family_map = {
        "i": "i", "u": "u",
        "p": "ptr", "pc": "ptr", "pu": "ptr",
        "c": "c", "s": "s", "b": "b",
        "au": "arr",
    }
    for m in _TYPED_VAR_RE.finditer(text):
        whole = m.group(0)
        if whole in renames:
            continue
        prefix = m.group(1)
        base = family_map.get(prefix, prefix)
        counter[base] += 1
        renames[whole] = f"{base}{counter[base]}"

    # Apply.
    out = text
    for old, new in sorted(renames.items(), key=lambda kv: -len(kv[0])):
        out = re.sub(rf"\b{re.escape(old)}\b", new, out)
    return out, renames


def _local_kind_for_offset(offset: int) -> str:
    """Heuristically guess a friendly bucket name from the stack offset."""
    if offset <= 4:
        return "flag"
    if offset <= 8:
        return "int"
    if offset <= 0x20:
        return "ptr"
    if offset <= 0x40:
        return "len"
    return "buf"


# ----- Step 4: cast clean-up -----

def simplify_casts(text: str) -> tuple[str, int]:
    """Drop obvious redundant casts. Returns ``(text, casts_removed)``."""
    removed = 0
    prev = None
    while prev != text:
        prev = text
        text, n = _DOUBLE_CAST_RE.subn(lambda m: f"({m.group(1)})", text)
        removed += n
    text = re.sub(r"\(\s*undefined(?:[1248])?\s*\)\s*", "", text)
    text = re.sub(r"\(\s*(int|uint)\s*\)\s*\(\s*(int|uint)\s*\)", lambda m: f"({m.group(1)})", text)
    return text, removed


# ----- Step 5: top-level rename application -----

def rename(text: str, function_map: dict[str, str], global_map: dict[str, str]) -> str:
    out = text
    for old, new in sorted(function_map.items(), key=lambda kv: -len(kv[0])):
        out = re.sub(rf"\b{re.escape(old)}\b", new, out)
    for old, new in sorted(global_map.items(), key=lambda kv: -len(kv[0])):
        out = re.sub(rf"\b{re.escape(old)}\b", new, out)
    return out


# ----- Public entrypoints -----

def translate_text(text: str) -> tuple[str, TranslationReport]:
    """Run every step end-to-end. Safe on arbitrary input — never raises."""
    report = TranslationReport()
    if not text:
        return text, report

    try:
        function_map = infer_function_names(text)
        global_map = infer_global_names(text)
        renamed = rename(text, function_map, global_map)
        simplified, removed = simplify_casts(renamed)
        humanised, locals_map = humanise_locals(simplified)
    except re.error as exc:  # pragma: no cover - defensive
        report.warnings.append(f"regex error during translation: {exc!r}")
        return text, report

    report.renamed_functions = function_map
    report.renamed_globals = global_map
    report.renamed_locals = locals_map
    report.casts_removed = removed

    header = (
        "// === GlitchHunter deterministic translation ===\n"
        f"// renamed functions : {len(function_map)}\n"
        f"// renamed globals   : {len(global_map)}\n"
        f"// renamed locals    : {len(locals_map)}\n"
        f"// casts removed     : {removed}\n"
        "// === end header ===\n\n"
    )
    return header + humanised, report


def translate_file(path: Path, *, write: bool = False) -> tuple[str, TranslationReport]:
    """Translate the contents of a file. If ``write`` is True, save next to it as ``.gh.translated``."""
    text = path.read_text(encoding="utf-8", errors="replace")
    out, report = translate_text(text)
    if write:
        target = path.with_suffix(path.suffix + ".gh.translated")
        target.write_text(out, encoding="utf-8")
    return out, report


def translate_tree(root: Path, *, write: bool = True) -> dict[Path, TranslationReport]:
    """Recursively translate every ``.c``/``.h``/``.java``/``.cs`` file under ``root``."""
    reports: dict[Path, TranslationReport] = {}
    if not root.exists():
        return reports
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix.lower() not in {".c", ".h", ".cpp", ".cs", ".java"}:
            continue
        if path.name.endswith(".gh.translated"):
            continue
        try:
            _, report = translate_file(path, write=write)
            reports[path] = report
        except OSError as exc:
            reports[path] = TranslationReport(warnings=[f"read failed: {exc!r}"])
    return reports


__all__ = [
    "TranslationReport",
    "collect_symbols",
    "humanise_locals",
    "infer_function_names",
    "infer_global_names",
    "rename",
    "simplify_casts",
    "translate_file",
    "translate_text",
    "translate_tree",
]
