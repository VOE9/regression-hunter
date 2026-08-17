"""
Searches a local clone of the target repository for files that look like
they belong to the same "family" as the file an advisory says was fixed,
but which don't contain any of the protective symbols extracted from that
advisory's own fix text.

Two search tiers, in order of confidence:

1. Same-directory siblings of the advisory's origin file — this is the
   check that would have caught the git_fetch.go regression this project
   found by hand in portainer/portainer: the fixed file and the still-
   vulnerable file sat in the same directory, handling the same resource.
2. Repo-wide files whose path matches the advisory's resource keywords —
   lower confidence, cast wider, useful when the origin file couldn't be
   identified from the advisory text at all.
"""
from __future__ import annotations

from pathlib import Path

from .models import Candidate, FixSignature

SOURCE_EXTENSIONS = {
    ".go", ".php", ".java", ".py", ".js", ".ts", ".rb", ".cs", ".kt",
}

EXCLUDED_DIR_NAMES = {
    ".git", "node_modules", "vendor", "dist", "build", "target",
    "__pycache__", ".venv", "venv", "third_party", "testdata",
}

TEST_FILE_MARKERS = ("_test.", ".test.", "test_", "/tests/", "/test/", "spec.")

# Filenames that are almost never individual request handlers by convention
# across the languages/frameworks this tool has been exercised against
# (Go, PHP/Laravel) — shared routing tables, response DTOs, or generic
# helpers. Excluding them removes a reliable source of noise: they rarely
# contain per-request authorization logic, so flagging them as "missing"
# a protective symbol is almost always a false positive.
NON_HANDLER_BASENAMES = {
    "handler.go", "handler.php", "utils.go", "utils.php", "helpers.go",
    "helpers.php", "types.go", "response.go", "responses.go",
}


def _is_test_file(path: Path) -> bool:
    lowered = str(path).lower()
    return any(marker in lowered for marker in TEST_FILE_MARKERS)


def _is_non_handler_file(path: Path) -> bool:
    return path.name.lower() in NON_HANDLER_BASENAMES


def _missing_symbols(file_text: str, protective_symbols: list[str]) -> list[str]:
    return [sym for sym in protective_symbols if sym not in file_text]


def _same_directory_candidates(sig: FixSignature, origin_path: Path, repo_root: Path) -> list[Candidate]:
    candidates: list[Candidate] = []
    directory = origin_path.parent
    if not directory.is_dir():
        return candidates

    for sibling in sorted(directory.iterdir()):
        if sibling == origin_path or not sibling.is_file():
            continue
        if sibling.suffix not in SOURCE_EXTENSIONS or _is_test_file(sibling) or _is_non_handler_file(sibling):
            continue

        try:
            text = sibling.read_text(errors="ignore")
        except OSError:
            continue

        if not sig.protective_symbols:
            continue  # nothing to check for; repo-wide keyword pass may still help

        missing = _missing_symbols(text, sig.protective_symbols)
        if not missing:
            continue  # this sibling has every protective symbol the fix introduced

        all_missing = len(missing) == len(sig.protective_symbols)
        confidence = "high" if all_missing else "medium"
        rationale = (
            f"Same directory as the fixed file ({origin_path.name}). "
            f"{'None' if all_missing else f'{len(missing)}/{len(sig.protective_symbols)}'} "
            f"of the protective symbol(s) introduced by {sig.advisory.ghsa_id} "
            f"appear in this file: {', '.join(missing)}."
        )
        candidates.append(
            Candidate(
                file_path=str(sibling.relative_to(repo_root)),
                origin_advisory=sig.advisory,
                matched_resource_keywords=[],
                missing_symbols=missing,
                confidence=confidence,
                rationale=rationale,
            )
        )
    return candidates


def _repo_wide_keyword_candidates(
    sig: FixSignature, repo_root: Path, exclude: set[str], max_results: int = 15,
) -> list[Candidate]:
    if not sig.resource_keywords or not sig.protective_symbols:
        # With no protective symbols there is nothing to check for; a bare
        # keyword-path match alone is not a meaningful signal on its own.
        return []

    candidates: list[Candidate] = []
    for path in repo_root.rglob("*"):
        if len(candidates) >= max_results:
            break
        if not path.is_file() or path.suffix not in SOURCE_EXTENSIONS:
            continue
        if any(part in EXCLUDED_DIR_NAMES for part in path.parts):
            continue
        rel = str(path.relative_to(repo_root))
        if rel in exclude or _is_test_file(path) or _is_non_handler_file(path):
            continue

        lowered_path = rel.lower()
        matched_keywords = [kw for kw in sig.resource_keywords if kw in lowered_path]
        if len(matched_keywords) < 3:
            # Require 3+ keyword hits in the path itself. Two is not enough: a project's own
            # pervasive vocabulary (e.g. "stack" in a project about stacks) trivially matches
            # every file in an entire subsystem directory on just 1-2 generic words.
            continue

        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue

        # protective_symbols is guaranteed non-empty here (early return above)
        missing = _missing_symbols(text, sig.protective_symbols)
        if not missing:
            continue

        candidates.append(
            Candidate(
                file_path=rel,
                origin_advisory=sig.advisory,
                matched_resource_keywords=matched_keywords,
                missing_symbols=missing,
                confidence="low",
                rationale=(
                    f"Path matches {len(matched_keywords)} resource keyword(s) from "
                    f"{sig.advisory.ghsa_id} ({', '.join(matched_keywords)}), found via repo-wide "
                    "search rather than same-directory adjacency — treat as a weaker lead."
                ),
            )
        )
    return candidates


def find_candidates(sig: FixSignature, repo_root: Path) -> list[Candidate]:
    candidates: list[Candidate] = []

    if sig.origin_file:
        origin_path = repo_root / sig.origin_file
        if origin_path.exists():
            candidates.extend(_same_directory_candidates(sig, origin_path, repo_root))

    # The origin file is the one the advisory says WAS fixed — it must never
    # be flagged as a candidate for its own regression, however the two
    # search passes above characterize it.
    exclude = {c.file_path for c in candidates}
    if sig.origin_file:
        exclude.add(sig.origin_file)
    candidates.extend(_repo_wide_keyword_candidates(sig, repo_root, exclude=exclude))

    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda c: order.get(c.confidence, 3))
    return candidates
