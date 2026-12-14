"""Advisory data from OSV.dev, which needs no token.

OSV carries each GitHub advisory's references, and for most of them that
includes the URL of the commit that fixed it. That commit is the single
most useful input this tool has: it shows exactly which guard was added and
in which file, instead of guessing from the advisory's prose.
"""
from __future__ import annotations

import re

import requests

from . import cache
from .models import Advisory

OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"

_COMMIT_URL_RE = re.compile(
    r"https://github\.com/([\w.-]+)/([\w.-]+)/commit/([0-9a-f]{7,40})", re.IGNORECASE
)
_PULL_URL_RE = re.compile(r"https://github\.com/([\w.-]+)/([\w.-]+)/pull/(\d+)", re.IGNORECASE)


def fetch_osv(vuln_id: str, offline: bool = False) -> dict | None:
    cached = cache.load("osv", vuln_id, ttl=None if offline else cache.DEFAULT_TTL_SECONDS)
    if cached is not None or offline:
        return cached
    try:
        resp = requests.get(OSV_VULN_URL.format(id=vuln_id), timeout=30)
    except requests.exceptions.RequestException:
        return None
    if resp.status_code != 200:
        return None
    data = resp.json()
    cache.store("osv", vuln_id, data)
    return data


def commits_for_repo(urls: list[str], owner: str, repo: str) -> list[str]:
    """Commit SHAs from URLs that point at owner/repo itself (case-insensitive).
    Commits in forks or other projects are ignored: they are not in the clone."""
    shas: list[str] = []
    for url in urls:
        for m in _COMMIT_URL_RE.finditer(url):
            if m.group(1).lower() == owner.lower() and m.group(2).lower() == repo.lower():
                sha = m.group(3).lower()
                if sha not in shas:
                    shas.append(sha)
    return shas


def pulls_for_repo(urls: list[str], owner: str, repo: str) -> list[str]:
    pulls: list[str] = []
    for url in urls:
        for m in _PULL_URL_RE.finditer(url):
            if m.group(1).lower() == owner.lower() and m.group(2).lower() == repo.lower():
                if m.group(0) not in pulls:
                    pulls.append(m.group(0))
    return pulls


def enrich_with_fix_refs(advisory: Advisory, owner: str, repo: str, offline: bool = False) -> Advisory:
    """Adds fix commit SHAs / PR URLs from OSV references and from the
    advisory's own text. Never removes anything already present."""
    urls: list[str] = [advisory.description or ""]
    data = fetch_osv(advisory.ghsa_id, offline=offline)
    if data:
        urls.extend(ref.get("url", "") for ref in data.get("references", []) or [])
    for sha in commits_for_repo(urls, owner, repo):
        if sha not in advisory.fix_commits:
            advisory.fix_commits.append(sha)
    for pr in pulls_for_repo(urls, owner, repo):
        if pr not in advisory.fix_pulls:
            advisory.fix_pulls.append(pr)
    for version in fixed_versions(data or {}):
        if version not in advisory.fixed_versions:
            advisory.fixed_versions.append(version)
    return advisory


def fixed_versions(data: dict) -> list[str]:
    """'fixed' events from the advisory's affected ranges, newest first."""
    out: list[str] = []
    for affected in data.get("affected", []) or []:
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                v = event.get("fixed")
                if v and v not in out:
                    out.append(v)
    return out


def advisory_from_osv(vuln_id: str, offline: bool = False) -> Advisory | None:
    """Builds an Advisory from OSV alone, for runs given explicit GHSA ids
    that should not touch the rate-limited GitHub API at all."""
    data = fetch_osv(vuln_id, offline=offline)
    if not data:
        return None
    aliases = data.get("aliases") or []
    cve = next((a for a in aliases if a.startswith("CVE-")), None)
    severity = (data.get("database_specific") or {}).get("severity")
    cwes = (data.get("database_specific") or {}).get("cwe_ids") or []
    html = next(
        (r.get("url") for r in data.get("references", []) or [] if "/security/advisories/" in r.get("url", "")),
        f"https://github.com/advisories/{vuln_id}",
    )
    return Advisory(
        fixed_versions=fixed_versions(data),
        ghsa_id=data.get("id", vuln_id),
        cve_id=cve,
        summary=data.get("summary", ""),
        description=data.get("details", ""),
        severity=severity.lower() if isinstance(severity, str) else None,
        cwe_ids=list(cwes),
        published_at=data.get("published"),
        html_url=html,
    )
