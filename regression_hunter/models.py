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
    # Fix commit SHAs and pull-request URLs for THIS repository, taken from
    # the advisory's references (OSV) or its own text. Empty when unknown.
    fix_commits: list[str] = field(default_factory=list)
    fix_pulls: list[str] = field(default_factory=list)
    # Versions the advisory says contain the fix (e.g. "2.39.1"), used to
    # locate the fix commit when no commit URL is published.
    fixed_versions: list[str] = field(default_factory=list)


@dataclass
class GuardEvidence:
    """One protective call the real fix commit added, with the exact line."""
    symbol: str
    file_path: str
    line: str
    commit: str
    function: str | None = None  # the function the guard was added inside


@dataclass
class FixSignature:
    """What we believe a fix looked like.

    `source` says where the belief comes from:
    - "diff": read from the actual fix commit(s) in the local clone. This is
      evidence, not a guess: every guard listed was added by that commit.
    - "text": extracted heuristically from the advisory's prose. Best effort.
    """
    advisory: Advisory
    protective_symbols: list[str]
    origin_file: str | None
    origin_snippet: str | None
    resource_keywords: list[str]
    source: str = "text"
    origin_files: list[str] = field(default_factory=list)
    guard_evidence: list[GuardEvidence] = field(default_factory=list)
    fix_commits_used: list[str] = field(default_factory=list)

    def all_origin_files(self) -> list[str]:
        files = list(self.origin_files)
        if self.origin_file and self.origin_file not in files:
            files.insert(0, self.origin_file)
        return files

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
    # Peer consensus: how many structurally similar files in the same
    # directory already contain the missing guard(s). "7 of 8 peers call X
    # and this file does not" is a much stronger lead than "X is absent".
    peers_with_guard: int = 0
    peer_total: int = 0
    origin_file: str | None = None
    fix_commit: str | None = None
    score: float = 0.0
    function: str | None = None  # set for function-level candidates
