"""Data model shared across the pipeline."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Advisory:
    ghsa_id: str
    cve_id: str | None
    summary: str
    description: str
    severity: str | None
    cwe_ids: list[str] = field(default_factory=list)
    published_at: str | None = None
    html_url: str | None = None


@dataclass
class FixSignature:
    """What we believe a fix looked like, extracted heuristically from an
    advisory's own text. Never treat this as ground truth — it is a
    best-effort guess used only to seed a search for candidates."""
    advisory: Advisory
    protective_symbols: list[str]
    origin_file: str | None
    origin_snippet: str | None
    resource_keywords: list[str]

    def is_usable(self) -> bool:
        """A signature with no protective symbols and no resource keywords
        gives the sibling search nothing to anchor on."""
        return bool(self.protective_symbols) or bool(self.resource_keywords)


@dataclass
class Candidate:
    file_path: str
    origin_advisory: Advisory
    matched_resource_keywords: list[str]
    missing_symbols: list[str]
    confidence: str  # "high" | "medium" | "low"
    rationale: str
