"""
CLI entrypoint.

Usage:
    python3 -m regression_hunter <owner/repo> --clone-path /path/to/local/clone [options]

The local clone path must already exist (this tool deliberately does not
clone repositories itself — you choose what you check out and where).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .advisories import fetch_advisories, filter_advisories
from .extract import build_fix_signature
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
    parser.add_argument("repo", help="owner/repo, e.g. portainer/portainer")
    parser.add_argument(
        "--clone-path", required=True, type=Path,
        help="path to an existing local clone of the repo to search",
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
        "--out", type=Path, default=None,
        help="write the Markdown report here instead of stdout",
    )
    args = parser.parse_args(argv)

    if "/" not in args.repo:
        parser.error("repo must be in owner/repo form")
    owner, repo = args.repo.split("/", 1)

    if not args.clone_path.is_dir():
        parser.error(f"--clone-path {args.clone_path} is not a directory")

    print(f"[*] Fetching security advisories for {args.repo}...", file=sys.stderr)
    try:
        all_advisories = fetch_advisories(owner, repo)
    except Exception as e:
        print(f"[!] Failed to fetch advisories: {e}", file=sys.stderr)
        return 1

    advisories = filter_advisories(all_advisories, min_severity=args.min_severity, limit=args.limit)
    print(f"[*] {len(all_advisories)} total advisories, processing {len(advisories)} (most severe/recent first)", file=sys.stderr)

    results = []
    for adv in advisories:
        sig = build_fix_signature(adv)
        if not sig.is_usable():
            continue
        candidates = find_candidates(sig, args.clone_path)
        results.append((sig, candidates))
        if candidates:
            print(f"[*] {adv.ghsa_id}: {len(candidates)} candidate(s)", file=sys.stderr)

    report = render_report(results, repo_label=args.repo)

    if args.out:
        args.out.write_text(report)
        print(f"[*] Report written to {args.out}", file=sys.stderr)
    else:
        print(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
