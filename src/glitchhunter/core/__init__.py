"""Core public API for GlitchHunter."""

from .config import AIConfig, Config, NetworkConfig, ScanConfig
from .languages import comment_syntax_for, detect_language, is_binary
from .models import (
    Category,
    ExploitPlan,
    Finding,
    FixPlan,
    Location,
    ScanContext,
    Severity,
    Side,
)
from .walker import iter_files

__all__ = [
    "AIConfig",
    "Category",
    "Config",
    "ExploitPlan",
    "Finding",
    "FixPlan",
    "Location",
    "NetworkConfig",
    "ScanConfig",
    "ScanContext",
    "Severity",
    "Side",
    "comment_syntax_for",
    "detect_language",
    "is_binary",
    "iter_files",
]
