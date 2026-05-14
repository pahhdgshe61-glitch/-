"""Core data models used across all GlitchHunter modules."""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class Severity(str, enum.Enum):
    """Severity ranking for a finding.

    `cosmetic` — visible only to the cheater (custom skin, local UI tweak).
    `progression` — speeds up unlocks but doesn't damage other players.
    `economy` — affects shared currency / inventory / leaderboards.
    `gameplay` — affects PvP fairness (damage, position, RNG).
    `rce` — remote code execution / data leak / auth bypass.
    """

    COSMETIC = "cosmetic"
    PROGRESSION = "progression"
    ECONOMY = "economy"
    GAMEPLAY = "gameplay"
    RCE = "rce"

    @property
    def score(self) -> int:
        return {"cosmetic": 1, "progression": 2, "economy": 3, "gameplay": 4, "rce": 5}[self.value]


class Category(str, enum.Enum):
    """Vulnerability category — used to group findings in reports and rules."""

    TRUST = "trust"          # Client-authoritative state
    CRYPTO = "crypto"        # Missing/weak signing, predictable RNG
    NET = "net"              # Rate-limit, replay, idempotency
    AUTH = "auth"            # Auth bypass, JWT issues, client-supplied user_id
    ECON = "econ"            # Currency / inventory / transactions
    TIME = "time"            # Client timestamp trust
    DEBUG = "debug"          # Dev commands, debug flags, exposed consoles
    INJECTION = "injection"  # SQL/NoSQL/cmd/path injection
    SECRETS = "secrets"      # Hardcoded keys, tokens, endpoints
    ASSETS = "assets"        # Shipping artefacts (.pdb, dev-build markers)


class Side(str, enum.Enum):
    """Which side of the architecture the finding lives on."""

    CLIENT = "client"
    SERVER = "server"
    SHARED = "shared"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class Location:
    """File + line range pointing at a finding's anchor."""

    path: str
    line_start: int = 0
    line_end: int = 0
    function: str | None = None
    snippet: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "function": self.function,
            "snippet": self.snippet,
        }


@dataclass(slots=True)
class ExploitPlan:
    """Step-by-step explanation of how an attacker exploits a finding."""

    summary: str
    steps: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    example_payload: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "steps": self.steps,
            "tools": self.tools,
            "example_payload": self.example_payload,
        }


@dataclass(slots=True)
class FixPlan:
    """Concrete fix guidance: WHERE + HOW + ready-to-use patch sketch."""

    summary: str
    server_changes: list[str] = field(default_factory=list)
    client_changes: list[str] = field(default_factory=list)
    patch_before: str | None = None
    patch_after: str | None = None
    test_sketch: str | None = None
    references: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "server_changes": self.server_changes,
            "client_changes": self.client_changes,
            "patch_before": self.patch_before,
            "patch_after": self.patch_after,
            "test_sketch": self.test_sketch,
            "references": self.references,
        }


@dataclass(slots=True)
class Finding:
    """A single audit finding produced by any GlitchHunter module."""

    rule_id: str
    title: str
    description: str
    category: Category
    severity: Severity
    side: Side
    location: Location
    exploit: ExploitPlan
    fix: FixPlan
    confidence: float = 0.7
    tags: list[str] = field(default_factory=list)
    ai_notes: str | None = None

    @property
    def fingerprint(self) -> str:
        """Stable id used for de-duplication and cross-run comparison."""
        seed = f"{self.rule_id}|{self.location.path}|{self.location.line_start}|{self.title}"
        return hashlib.sha1(seed.encode("utf-8")).hexdigest()[:16]

    def as_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "title": self.title,
            "description": self.description,
            "category": self.category.value,
            "severity": self.severity.value,
            "side": self.side.value,
            "confidence": self.confidence,
            "tags": list(self.tags),
            "location": self.location.as_dict(),
            "exploit": self.exploit.as_dict(),
            "fix": self.fix.as_dict(),
            "ai_notes": self.ai_notes,
        }


@dataclass(slots=True)
class ScanContext:
    """Mutable context passed to scanners during a single run."""

    target_root: Path
    findings: list[Finding] = field(default_factory=list)
    languages_seen: set[str] = field(default_factory=set)
    files_scanned: int = 0
    bytes_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)


__all__ = [
    "Category",
    "ExploitPlan",
    "Finding",
    "FixPlan",
    "Location",
    "ScanContext",
    "Severity",
    "Side",
]
