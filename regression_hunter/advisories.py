"""Fetches a repository's own published GitHub Security Advisories (GHSA)."""
from __future__ import annotations

import os
import time
from dataclasses import asdict

import requests

from . import cache
from .models import Advisory

API_ROOT = "https://api.github.com"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}


def _headers() -> dict:
    headers = {"Accept": "application/vnd.github+json"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _get_with_retries(url: str, params: dict, attempts: int = 3) -> requests.Response:
    """GitHub API calls in practice see occasional transient connection
    timeouts; a couple of short retries clears most of them without
    making the whole tool feel flaky for something outside its control."""
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return requests.get(url, headers=_headers(), params=params, timeout=30)
        except requests.exceptions.RequestException as e:
            last_error = e
            if attempt < attempts:
                time.sleep(2 * attempt)
    raise last_error  # type: ignore[misc]


def fetch_advisories(owner: str, repo: str, per_page: int = 100, offline: bool = False) -> list[Advisory]:
    """Every published advisory for owner/repo, served from the on-disk
    cache when fresh (or always, with offline=True). When the API refuses
    because of the rate limit, a stale cached copy is used rather than
    failing the run."""
    key = f"{owner}/{repo}".lower()
    cached = cache.load("ghsa-list", key, ttl=None if offline else cache.DEFAULT_TTL_SECONDS)
    if cached is not None:
        return [Advisory(**item) for item in cached]
    if offline:
        raise RuntimeError(f"no cached advisories for {owner}/{repo}; run once online first")
    try:
        advisories = _fetch_advisories_live(owner, repo, per_page)
    except RuntimeError:
        stale = cache.load("ghsa-list", key, ttl=None)
        if stale is None:
            raise
        return [Advisory(**item) for item in stale]
    cache.store("ghsa-list", key, [asdict(a) for a in advisories])
    return advisories


def _fetch_advisories_live(owner: str, repo: str, per_page: int = 100) -> list[Advisory]:
    """Fetches every published security advisory for owner/repo.

    Uses the unauthenticated GitHub API by default (60 requests/hour limit);
    set the GITHUB_TOKEN environment variable to raise that to 5000/hour,
    which matters for repos with many advisories (e.g. dozens, paginated)."""
    advisories: list[Advisory] = []
    page = 1

    while True:
        resp = _get_with_retries(
            f"{API_ROOT}/repos/{owner}/{repo}/security-advisories",
            params={"per_page": per_page, "page": page, "state": "published"},
        )
        if resp.status_code == 403 and "rate limit" in resp.text.lower():
            reset = resp.headers.get("X-RateLimit-Reset")
            raise RuntimeError(
                "GitHub API rate limit hit. Set GITHUB_TOKEN for a higher limit. "
                f"(reset epoch: {reset})"
            )
        resp.raise_for_status()
        batch = resp.json()
        if not batch:
            break

        for item in batch:
            advisories.append(
                Advisory(
                    ghsa_id=item.get("ghsa_id", ""),
                    cve_id=item.get("cve_id"),
                    summary=item.get("summary", ""),
                    description=item.get("description") or "",
                    severity=item.get("severity"),
                    cwe_ids=[c.get("cwe_id") for c in (item.get("cwes") or []) if c.get("cwe_id")],
                    published_at=item.get("published_at"),
                    html_url=item.get("html_url"),
                )
            )

        if len(batch) < per_page:
            break
        page += 1
        time.sleep(0.2)  # be polite even within rate limits

    return advisories


def filter_advisories(
    advisories: list[Advisory],
    min_severity: str | None = None,
    limit: int | None = None,
) -> list[Advisory]:
    """Sorts newest-first and optionally filters by minimum severity /
    caps the count — useful since some repos (see: Gitea) have 80+
    advisories and you usually want to start with the most severe/recent."""
    pool = advisories
    if min_severity:
        threshold = SEVERITY_ORDER.get(min_severity, 4)
        pool = [a for a in pool if SEVERITY_ORDER.get(a.severity, 4) <= threshold]

    # Stable sort twice, lowest-priority key first: within the same
    # severity this leaves the most-recently-published advisory first.
    by_recency = sorted(pool, key=lambda a: a.published_at or "", reverse=True)
    ordered = sorted(by_recency, key=lambda a: SEVERITY_ORDER.get(a.severity, 4))
    if limit:
        ordered = ordered[:limit]
    return ordered
