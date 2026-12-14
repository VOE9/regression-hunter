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

import re
import subprocess
from pathlib import Path

from .consensus import assess_function_peers, assess_peers, assess_sibling_methods, assess_router_peers, is_router_file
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
    lowered = path.as_posix().lower()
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
        if sibling.suffix not in SOURCE_EXTENSIONS or _is_test_file(Path(sibling.name)) or _is_non_handler_file(sibling):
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
        # Text-derived signatures carry no evidence from the fix itself, so
        # they are capped at medium: "high" is reserved for leads backed by
        # the real fix commit and its peers.
        confidence = "medium" if all_missing else "low"
        rationale = (
            f"Same directory as the fixed file ({origin_path.name}). "
            f"{'None' if all_missing else f'{len(missing)}/{len(sig.protective_symbols)}'} "
            f"of the protective symbol(s) introduced by {sig.advisory.ghsa_id} "
            f"appear in this file: {', '.join(missing)}."
        )
        candidates.append(
            Candidate(
                file_path=sibling.relative_to(repo_root).as_posix(),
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
        # Judge only the path inside the clone: a "build" or "tests" folder
        # above the clone must not exclude the whole repository.
        rel_path = path.relative_to(repo_root)
        if any(part in EXCLUDED_DIR_NAMES for part in rel_path.parts):
            continue
        rel = rel_path.as_posix()
        if rel in exclude or _is_test_file(Path("/" + rel)) or _is_non_handler_file(path):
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
    origins = sig.all_origin_files()

    if sig.source == "diff":
        candidates.extend(_consensus_candidates(sig, repo_root))
    elif sig.origin_file:
        origin_path = repo_root / sig.origin_file
        if origin_path.exists():
            candidates.extend(_same_directory_candidates(sig, origin_path, repo_root))

    # A file the fix itself changed is never flagged as a whole; only a named
    # method in it that the fix did not touch can be (sibling-method pass).
    exclude = {c.file_path for c in candidates} | set(origins)
    candidates = [c for c in candidates if c.file_path not in set(origins) or c.function]
    candidates.extend(_repo_wide_keyword_candidates(sig, repo_root, exclude=exclude))

    order = {"high": 0, "medium": 1, "low": 2}
    candidates.sort(key=lambda c: (order.get(c.confidence, 3), -c.score))
    return candidates


def _function_candidates(sig: FixSignature, repo_root: Path) -> tuple[list[Candidate], set[tuple[str, str]]]:
    """Same-named functions next to each function the fix guarded.

    Returns the candidates and the (origin file, guard) pairs they covered,
    so the file-level pass does not repeat them."""
    out: list[Candidate] = []
    covered: set[tuple[str, str]] = set()
    groups: dict[tuple[str, str], list[str]] = {}
    commits: dict[tuple[str, str], str] = {}
    for g in sig.guard_evidence:
        if g.function:
            key = (g.file_path, g.function)
            groups.setdefault(key, [])
            if g.symbol not in groups[key]:
                groups[key].append(g.symbol)
            commits.setdefault(key, g.commit)
    origins = set(sig.origin_files)
    for (origin_rel, func), guards in groups.items():
        origin = repo_root / origin_rel
        if not origin.exists():
            continue
        verdicts = assess_function_peers(origin, func, guards)
        if not verdicts:
            continue
        covered.update((origin_rel, s) for s in guards)
        commit = commits[(origin_rel, func)]
        for v in verdicts:
            rel = v.path.relative_to(repo_root).as_posix()
            if rel in origins:
                continue
            who = f"`{v.owner}.{func}`" if v.owner else f"`{func}`"
            out.append(Candidate(
                file_path=rel,
                origin_advisory=sig.advisory,
                matched_resource_keywords=[],
                missing_symbols=v.missing,
                confidence=v.confidence,
                rationale=(
                    f"The fix for {sig.advisory.ghsa_id} (commit {commit[:12]}) added "
                    f"{', '.join(f'`{s}`' for s in guards)} inside `{func}` in `{origin.name}`. "
                    f"{who} in this file lacks {', '.join(f'`{m}`' for m in v.missing)}; "
                    f"{v.holders} of {v.total} `{func}` definitions in this directory have it. "
                    f"Body similarity to the fixed `{func}`: {v.similarity:.2f}."
                    + (f" It does call {', '.join(f'`{o}`' for o in v.other_guards[:3])}, which may be "
                       "an equivalent check (downgraded)." if v.other_guards else "")
                ),
                peers_with_guard=v.holders,
                peer_total=v.total,
                origin_file=origin_rel,
                fix_commit=commit,
                score=round(v.score, 3),
                function=f"{v.owner}.{func}" if v.owner else func,
            ))
    return out, covered


_GROUP_DEF = r"{var}\s*:?=\s*[\w.]+\.Group\(([^\n]*)\)"


def _mount_guards(repo_root: Path, origin_rel: str, method: str) -> list[str]:
    """Middleware applied where a Go route-registration function is mounted.

    nginx-ui's backup.InitSetupRouter(setup) registers an unauthenticated
    restore route, but `setup` is `root.Group("/setup", middleware.SetupAuthRequired())`
    in router/routers.go. Looking only at the router file misses that."""
    if not origin_rel.endswith(".go"):
        return []
    pkg = Path(origin_rel).parent.name
    res = subprocess.run(
        ["git", "-C", str(repo_root), "grep", "-n", "-E", rf"\b{re.escape(pkg)}\.{re.escape(method)}\(\s*\w+", "--", "*.go"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    found: list[str] = []
    for hit in res.stdout.splitlines()[:5]:
        path, _, rest = hit.split(":", 2)
        m = re.search(rf"\b{re.escape(pkg)}\.{re.escape(method)}\(\s*(\w+)", rest)
        if not m:
            continue
        try:
            text = (repo_root / path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for g in re.finditer(_GROUP_DEF.format(var=re.escape(m.group(1))), text):
            found += re.findall(r"(?:middleware\.)?\b([A-Z]\w*(?:Auth|Required|Require|Guard|Only|Admin)\w*)\s*\(", g.group(1))
    return list(dict.fromkeys(found))


def _sibling_method_candidates(sig: FixSignature, repo_root: Path) -> list[Candidate]:
    """Handlers in the fixed file itself that the fix did not touch."""
    out: list[Candidate] = []
    for origin_rel in sig.origin_files:
        origin = repo_root / origin_rel
        if not origin.exists():
            continue
        evidence = [g for g in sig.guard_evidence if g.file_path == origin_rel]
        funcs = [g.function for g in evidence if g.function]
        if not funcs:
            continue
        guards = list(dict.fromkeys(g.symbol for g in evidence))
        commit = evidence[0].commit
        for v in assess_sibling_methods(origin, guards, funcs):
            mounted = _mount_guards(repo_root, origin_rel, v.method)
            if mounted:
                v.other_guards = (v.other_guards or []) + [f"{m} (where it is mounted)" for m in mounted]
                v.confidence, v.score = "low", v.score * 0.6
            fixed = ", ".join(f"`{f}`" for f in list(dict.fromkeys(funcs))[:4])
            rationale = (
                f"The fix for {sig.advisory.ghsa_id} (commit {commit[:12]}) added "
                f"{', '.join(f'`{g}`' for g in guards[:3])} to {fixed} in this file. "
                f"`{v.method}` is a handler of the same kind in the same file and has none of them; "
                f"{v.guarded} of {v.handlers} such handlers here do."
            )
            if v.shared_nouns:
                rationale += f" It works on the same resource ({', '.join(v.shared_nouns)})."
            if v.other_guards:
                rationale += (f" It does call {', '.join(f'`{o}`' for o in v.other_guards[:3])}, "
                              "which may be an equivalent check (downgraded).")
            out.append(Candidate(
                file_path=origin_rel,
                origin_advisory=sig.advisory,
                matched_resource_keywords=[],
                missing_symbols=v.missing,
                confidence=v.confidence,
                rationale=rationale,
                peers_with_guard=v.guarded,
                peer_total=v.handlers,
                origin_file=origin_rel,
                fix_commit=commit,
                score=round(v.score, 3),
                function=v.method,
            ))
    return out


def _consensus_candidates(sig: FixSignature, repo_root: Path) -> list[Candidate]:
    """Function-level comparison first, then peers of each guarded file."""
    out, covered = _function_candidates(sig, repo_root)
    out += _sibling_method_candidates(sig, repo_root)
    seen: set[str] = {c.file_path for c in out}
    for origin_rel in sig.origin_files:
        origin = repo_root / origin_rel
        if not origin.exists():
            continue  # renamed or removed since the fix; nothing to compare against
        guards = [g.symbol for g in sig.guard_evidence
                  if g.file_path == origin_rel and (origin_rel, g.symbol) not in covered]
        guards = list(dict.fromkeys(guards))
        if not guards:
            continue
        commit = next((g.commit for g in sig.guard_evidence if g.file_path == origin_rel), None)
        router = is_router_file(origin)
        for v in (assess_router_peers(origin, guards) if router else assess_peers(origin, guards)):
            rel = v.path.relative_to(repo_root).as_posix()
            if rel in seen or rel in sig.origin_files:
                continue
            seen.add(rel)
            shape_note = {
                True: "same handler shape as the fixed file",
                False: "different shape from the fixed file",
                None: "handler shape not determinable",
            }[v.shape_match]
            if router:
                rationale = (
                    f"The fix for {sig.advisory.ghsa_id} (commit {commit[:12] if commit else '?'}) added "
                    f"{', '.join(f'`{g}`' for g in guards)} to the route table `{origin_rel}`. "
                    f"This neighbouring route table lacks {', '.join(f'`{m}`' for m in v.missing)}; "
                    f"`{v.best_guard}` is used by {v.peers_with_guard} of {v.peer_total} `{origin.name}` files "
                    "in sibling modules. Check whether this module's routes need the same protection."
                )
            else:
                rationale = (
                    f"The fix for {sig.advisory.ghsa_id} (commit {commit[:12] if commit else '?'}) added "
                    f"{', '.join(f'`{g}`' for g in guards)} to `{origin.name}`. "
                    f"This file, in the same directory, lacks {', '.join(f'`{m}`' for m in v.missing)}; "
                    f"`{v.best_guard}` is used by {v.peers_with_guard} of {v.peer_total} files in this directory. "
                    f"Call-profile similarity to the fixed file: {v.similarity:.2f}; {shape_note}."
                )
                if v.covered_by:
                    rationale += (f" Downgraded: the class declares `{v.covered_by}`, which may already "
                                  "protect every action in it; confirm it covers this case.")
            out.append(Candidate(
                file_path=rel,
                origin_advisory=sig.advisory,
                matched_resource_keywords=[],
                missing_symbols=v.missing,
                confidence=v.confidence,
                rationale=rationale,
                peers_with_guard=v.peers_with_guard,
                peer_total=v.peer_total,
                origin_file=origin_rel,
                fix_commit=commit,
                score=round(v.score, 3),
            ))
    return out
