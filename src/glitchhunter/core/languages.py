"""Language detection from file extensions and content sniffing."""

from __future__ import annotations

from pathlib import Path

_EXT_MAP: dict[str, str] = {
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".cs": "csharp",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".py": "python",
    ".pyw": "python",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".swift": "swift",
    ".rs": "rust",
    ".lua": "lua",
    ".gd": "gdscript",
    ".gdshader": "gdshader",
    ".sh": "bash",
    ".bash": "bash",
    ".ps1": "powershell",
    ".rb": "ruby",
    ".php": "php",
    ".sql": "sql",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "ini",
    ".cfg": "ini",
    ".html": "html",
    ".htm": "html",
    ".xml": "xml",
    ".md": "markdown",
}

# Binary types we want to flag but not text-scan
_BINARY_EXT: set[str] = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".dat",
    ".pak",
    ".pck",
    ".bundle",
    ".unitypackage",
    ".apk",
    ".ipa",
    ".o",
    ".obj",
    ".a",
    ".lib",
    ".class",
    ".jar",
    ".pyc",
    ".pyo",
    ".luac",
    ".pdb",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".bmp",
    ".tga",
    ".dds",
    ".ogg",
    ".mp3",
    ".wav",
    ".mp4",
    ".webm",
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
}


def detect_language(path: Path) -> str | None:
    """Return a short language name or None if unsupported / binary."""
    ext = path.suffix.lower()
    if ext in _BINARY_EXT:
        return None
    return _EXT_MAP.get(ext)


def is_binary(path: Path) -> bool:
    return path.suffix.lower() in _BINARY_EXT


def comment_syntax_for(language: str) -> tuple[str, tuple[str, str] | None]:
    """Return (line_comment_prefix, optional (block_open, block_close))."""
    block: dict[str, tuple[str, tuple[str, str] | None]] = {
        "c": ("//", ("/*", "*/")),
        "cpp": ("//", ("/*", "*/")),
        "csharp": ("//", ("/*", "*/")),
        "javascript": ("//", ("/*", "*/")),
        "typescript": ("//", ("/*", "*/")),
        "java": ("//", ("/*", "*/")),
        "kotlin": ("//", ("/*", "*/")),
        "go": ("//", ("/*", "*/")),
        "rust": ("//", ("/*", "*/")),
        "swift": ("//", ("/*", "*/")),
        "python": ("#", None),
        "lua": ("--", ("--[[", "]]")),
        "gdscript": ("#", None),
        "bash": ("#", None),
        "ruby": ("#", None),
        "php": ("//", ("/*", "*/")),
    }
    return block.get(language, ("#", None))


__all__ = ["comment_syntax_for", "detect_language", "is_binary"]
