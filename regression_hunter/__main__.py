"""
CLI entrypoint.

Usage:
    python3 -m regression_hunter <owner/repo> --clone-path /path/to/local/clone [options]

The local clone path must already exist (this tool deliberately does not
clone repositories itself — you choose what you check out and where). It
may be shallow: the fix commits it needs are fetched one by one.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .advisories import fetch_advisories, filter_advisories
from .export import to_json, to_sarif
from .extract import build_fix_signature, build_signature_from_repo
from .osv import advisory_from_osv, enrich_with_fix_refs
from .report import render_report
from .siblings import find_candidates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="regression-hunter",
        description=(
            "Finds candidate locations where a project's own previously-fixed "
            "security advisory may not have been applied to a sibling file. "
            "Produces a list for MANUAL review, not findings."
        ),
    )
    parser.add_argument("repo", help="owner/repo, e.g. portainer/portainer (a label only in --audit mode)")
    parser.add_argument(
        "--clone-path", required=True, type=Path,
        help="path to an existing local clone of the repo to search",
    )
    parser.add_argument(
        "--ghsa", action="append", default=[], metavar="GHSA-ID",
        help="analyse only these advisories, read from OSV.dev (no GitHub API call); repeatable",
    )
    parser.add_argument(
        "--min-severity", choices=["critical", "high", "medium", "low"], default=None,
        help="only consider advisories at or above this severity",
    )
    parser.add_argument(
        "--limit", type=int, default=20,
        help="max number of (most severe/recent) advisories to process (default: 20)",
    )
    parser.add_argument(
        "--min-confidence", choices=["high", "medium", "low"], default="low",
        help="hide candidates below this confidence (default: show all)",
    )
    parser.add_argument(
        "--text-only", action="store_true",
        help="ignore fix commits and use only the advisory text (the 0.1 behaviour)",
    )
    parser.add_argument(
        "--no-fetch", action="store_true",
        help="never fetch missing fix commits from origin; use only what the clone has",
    )
    parser.add_argument(
        "--offline", action="store_true",
        help="use only cached advisory data; make no network requests",
    )
    parser.add_argument(
        "--audit", action="store_true",
        help="no advisory needed: learn each handler directory's own access check from the majority "
             "and list the handlers that skip it",
    )
    parser.add_argument("--format", choices=["md", "json", "sarif"], default="md")
    parser.add_argument(
        "--out", type=Path, default=None,
        help="write the report here instead of stdout",
    )
    args = parser.parse_args(argv)

    if "/" not in args.repo:
        parser.error("repo must be in owner/repo form")
    owner, repo = args.repo.split("/", 1)

    if not args.clone_path.is_dir():
        parser.error(f"--clone-path {args.clone_path} is not a directory")

    if args.audit:
        return _run_audit(args)

    if args.ghsa:
        advisories = []
        for ghsa in args.ghsa:
            adv = advisory_from_osv(ghsa, offline=args.offline)
            if adv is None:
                print(f"[!] {ghsa}: not found on OSV (unreviewed advisories are not mirrored there)", file=sys.stderr)
                continue
            advisories.append(adv)
        print(f"[*] Analysing {len(advisories)} advisory(ies) given on the command line", file=sys.stderr)
    else:
        print(f"[*] Fetching security advisories for {args.repo}...", file=sys.stderr)
        try:
            all_advisories = fetch_advisories(owner, repo, offline=args.offline)
        except Exception as e:
            print(f"[!] Failed to fetch advisories: {e}", file=sys.stderr)
            print("[!] Tip: pass --ghsa GHSA-xxxx-xxxx-xxxx to analyse specific advisories via OSV.dev "
                  "without the GitHub API.", file=sys.stderr)
            return 1
        advisories = filter_advisories(all_advisories, min_severity=args.min_severity, limit=args.limit)
        print(f"[*] {len(all_advisories)} total advisories, processing {len(advisories)} "
              "(most severe/recent first)", file=sys.stderr)

    rank = {"high": 0, "medium": 1, "low": 2}
    floor = rank[args.min_confidence]
    results = []
    stats = {"diff": 0, "text": 0}
    # One release commit often fixes several advisories at once; the same
    # (file, missing guards, fix commit) lead is reported under the first only.
    reported: set[tuple] = set()
    for adv in advisories:
        if args.text_only:
            sig = build_fix_signature(adv)
        else:
            enrich_with_fix_refs(adv, owner, repo, offline=args.offline)
            sig = build_signature_from_repo(adv, args.clone_path, allow_fetch=not (args.no_fetch or args.offline))
        if not sig.is_usable():
            continue
        stats[sig.source] = stats.get(sig.source, 0) + 1
        candidates = []
        for c in find_candidates(sig, args.clone_path):
            key = (c.file_path, c.function, tuple(c.missing_symbols), c.fix_commit or adv.ghsa_id)
            if rank.get(c.confidence, 2) > floor or key in reported:
                continue
            reported.add(key)
            candidates.append(c)
        results.append((sig, candidates))
        source = "fix commit" if sig.source == "diff" else "advisory text"
        print(f"[*] {adv.ghsa_id}: {len(candidates)} candidate(s) [signature from {source}]", file=sys.stderr)

    print(f"[*] Signatures from fix commits: {stats['diff']}, from advisory text: {stats['text']}", file=sys.stderr)

    if args.format == "json":
        report = to_json(results, repo_label=args.repo)
    elif args.format == "sarif":
        report = to_sarif(results, repo_label=args.repo)
    else:
        report = render_report(results, repo_label=args.repo)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(report, encoding="utf-8")
        print(f"[*] Report written to {args.out}", file=sys.stderr)
    else:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(report)

    return 0


def _emit(report: str, out: Path | None) -> None:
    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
        print(f"[*] Report written to {out}", file=sys.stderr)
    else:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(report)


def _run_audit(args) -> int:
    from .audit import audit
    from .export import audit_to_json, audit_to_sarif
    from .report import render_audit_report

    print(f"[*] Auditing {args.clone_path} for handlers that skip their directory's access check...",
          file=sys.stderr)
    rank = {"high": 0, "medium": 1, "low": 2}
    leads = [l for l in audit(args.clone_path) if rank[l.confidence] <= rank[args.min_confidence]]
    counts = {k: sum(1 for l in leads if l.confidence == k) for k in rank}
    print(f"[*] {len(leads)} lead(s): {counts['high']} high, {counts['medium']} medium, {counts['low']} low",
          file=sys.stderr)
    if args.format == "json":
        report = audit_to_json(leads, args.repo)
    elif args.format == "sarif":
        report = audit_to_sarif(leads, args.repo)
    else:
        report = render_audit_report(leads, args.repo)
    _emit(report, args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
