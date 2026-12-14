"""Machine-readable output: JSON for scripts, SARIF for code-scanning UIs.

SARIF 2.1.0 is the format GitHub code scanning, VS Code's SARIF viewer and
most CI security dashboards ingest, so candidates can be triaged where a
team already reviews static-analysis results.
"""
from __future__ import annotations

import json

from . import __version__
from .models import Candidate, FixSignature

SARIF_LEVEL = {"high": "warning", "medium": "note", "low": "note"}


def _candidate_dict(sig: FixSignature, c: Candidate) -> dict:
    return {
        "file": c.file_path,
        "confidence": c.confidence,
        "score": c.score,
        "missing_guards": c.missing_symbols,
        "peers_with_guard": c.peers_with_guard,
        "peer_total": c.peer_total,
        "fixed_file": c.origin_file or sig.origin_file,
        "fix_commit": c.fix_commit,
        "function": c.function,
        "rationale": c.rationale,
    }


def to_json(results: list[tuple[FixSignature, list[Candidate]]], repo_label: str) -> str:
    payload = {
        "tool": "regression-hunter",
        "version": __version__,
        "repository": repo_label,
        "advisories": [
            {
                "ghsa_id": sig.advisory.ghsa_id,
                "cve_id": sig.advisory.cve_id,
                "summary": sig.advisory.summary,
                "severity": sig.advisory.severity,
                "url": sig.advisory.html_url,
                "signature_source": sig.source,
                "fix_commits": sig.fix_commits_used,
                "fixed_files": sig.all_origin_files(),
                "guards": [
                    {"symbol": g.symbol, "file": g.file_path, "line": g.line, "commit": g.commit,
                     "function": g.function}
                    for g in sig.guard_evidence
                ] or [{"symbol": s} for s in sig.protective_symbols],
                "candidates": [_candidate_dict(sig, c) for c in cands],
            }
            for sig, cands in results
        ],
    }
    return json.dumps(payload, indent=2)


def to_sarif(results: list[tuple[FixSignature, list[Candidate]]], repo_label: str) -> str:
    rules, sarif_results, seen_rules = [], [], set()
    for sig, cands in results:
        rule_id = f"incomplete-fix/{sig.advisory.ghsa_id}"
        if cands and rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": "SiblingMissingAdvisoryGuard",
                "shortDescription": {"text": f"Sibling may lack the fix for {sig.advisory.ghsa_id}"},
                "fullDescription": {"text": sig.advisory.summary or sig.advisory.ghsa_id},
                "helpUri": sig.advisory.html_url or f"https://github.com/advisories/{sig.advisory.ghsa_id}",
                "properties": {"tags": ["security", "variant-analysis", "incomplete-fix"]},
            })
        for c in cands:
            sarif_results.append({
                "ruleId": rule_id,
                "level": SARIF_LEVEL.get(c.confidence, "note"),
                "message": {"text": c.rationale},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": c.file_path}}}],
                "properties": {
                    "confidence": c.confidence,
                    "score": c.score,
                    "missingGuards": c.missing_symbols,
                    "fixCommit": c.fix_commit,
                },
            })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "regression-hunter",
                "version": __version__,
                "informationUri": "https://github.com/VOE9/regression-hunter",
                "rules": rules,
            }},
            "results": sarif_results,
            "properties": {"repository": repo_label},
        }],
    }
    return json.dumps(sarif, indent=2)
