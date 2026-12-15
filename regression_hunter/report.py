"""Renders the pipeline's output as a Markdown report for a human researcher."""
from __future__ import annotations

from .models import Candidate, FixSignature

CONFIDENCE_LABEL = {
    "high": "High",
    "medium": "Medium — from advisory text only: same directory as the named file, none of its symbols present",
    "low": "Low — from advisory text only: partially protected, or a repo-wide keyword match",
}


def render_report(signatures_and_candidates: list[tuple[FixSignature, list[Candidate]]], repo_label: str) -> str:
    lines: list[str] = []
    lines.append(f"# regression-hunter report — {repo_label}")
    lines.append("")
    lines.append(
        "**This report lists CANDIDATES for manual review. It does not claim "
        "any of them are vulnerabilities.** Every entry below is a heuristic "
        "guess seeded from the target project's own published security "
        "advisories — verify each one by reading the actual code before "
        "concluding anything. See METHODOLOGY.md for how this works and why."
    )
    lines.append("")

    total_candidates = sum(len(c) for _, c in signatures_and_candidates)
    advisories_with_hits = sum(1 for _, c in signatures_and_candidates if c)
    lines.append(
        f"Processed {len(signatures_and_candidates)} advisories; "
        f"{advisories_with_hits} produced at least one candidate; "
        f"{total_candidates} candidates total."
    )
    lines.append("")

    for sig, candidates in signatures_and_candidates:
        if not candidates:
            continue

        adv = sig.advisory
        lines.append(f"## {adv.ghsa_id}{f' / {adv.cve_id}' if adv.cve_id else ''} — {adv.summary}")
        lines.append("")
        lines.append(f"- **Severity:** {adv.severity or 'unknown'}")
        if adv.cwe_ids:
            lines.append(f"- **CWE:** {', '.join(adv.cwe_ids)}")
        if adv.html_url:
            lines.append(f"- **Advisory:** {adv.html_url}")
        if sig.source == "diff":
            lines.append(f"- **Fix commit(s):** {', '.join(f'`{c[:12]}`' for c in sig.fix_commits_used)}")
            lines.append(f"- **Files the fix guarded:** {', '.join(f'`{f}`' for f in sig.origin_files)}")
            lines.append("- **Guards the fix added** (from the commit diff):")
            for g in sig.guard_evidence[:8]:
                lines.append(f"  - `{g.symbol}` in `{g.file_path}`: `{g.line}`")
        else:
            if sig.origin_file:
                lines.append(f"- **Fixed file (per advisory text):** `{sig.origin_file}`")
            if sig.protective_symbols:
                lines.append(f"- **Extracted protective symbol(s):** {', '.join(f'`{s}`' for s in sig.protective_symbols)}")
        lines.append("")

        for cand in candidates:
            lines.append(f"### Candidate: `{cand.file_path}`")
            lines.append("")
            if sig.source == "diff":
                lines.append(
                    f"**Confidence:** {cand.confidence} (score {cand.score:.2f}; "
                    f"{cand.peers_with_guard}/{cand.peer_total} files in this directory use the guard)"
                )
            else:
                lines.append(f"**Confidence:** {CONFIDENCE_LABEL.get(cand.confidence, cand.confidence)}")
            lines.append("")
            lines.append(cand.rationale)
            lines.append("")
            lines.append(
                "**Next step:** open this file and manually check whether the same "
                "protective logic that this advisory added elsewhere genuinely "
                "applies here and is genuinely missing. Most candidates will turn "
                "out to be false positives — that is expected and fine; this tool's "
                "job is to narrow a large codebase down to a short list worth reading."
            )
            lines.append("")
            lines.append("---")
            lines.append("")

    if total_candidates == 0:
        lines.append(
            "No candidates found in this pass. This can genuinely mean the "
            "project's own fixes were applied thoroughly — a negative result "
            "here is a real (if less exciting) finding, not a tool failure."
        )
        lines.append("")

    return "\n".join(lines)


def render_audit_report(leads, repo_label: str) -> str:
    """Markdown for --audit mode: no advisory, the directory's majority is the reference."""
    lines = [f"# regression-hunter audit — {repo_label}", ""]
    lines.append(
        "**This report lists CANDIDATES for manual review, not vulnerabilities.** No advisory was "
        "used: in each directory of request handlers, the access check most handlers make is taken "
        "as the project's convention, and handlers that make none of it are listed. Many will be "
        "public by design, guarded by a route middleware the tool did not see, or checked further down."
    )
    lines.append("")
    by_conf = {k: [l for l in leads if l.confidence == k] for k in ("high", "medium", "low")}
    lines.append(f"{len(leads)} leads: {len(by_conf['high'])} high, {len(by_conf['medium'])} medium, "
                 f"{len(by_conf['low'])} low.")
    lines.append("")
    for conf in ("high", "medium", "low"):
        if not by_conf[conf]:
            continue
        lines.append(f"## {conf.capitalize()}")
        lines.append("")
        for l in by_conf[conf]:
            lines.append(f"### `{l.file_path}:{l.line}` — `{l.function}`")
            lines.append("")
            lines.append(f"**Score:** {l.score:.2f}; {l.holders}/{l.group_total} handlers in `{l.group}` "
                         f"make the check.")
            lines.append("")
            lines.append(l.rationale)
            if l.examples:
                lines.append("")
                lines.append("Handlers that do make it: " + ", ".join(f"`{e}`" for e in l.examples))
            lines.append("")
            lines.append("---")
            lines.append("")
    if not leads:
        lines.append("No handler skips its directory's access check. That is a real (if quiet) result.")
        lines.append("")
    return "\n".join(lines)
