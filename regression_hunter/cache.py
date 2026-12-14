"""A small on-disk JSON cache, so re-runs cost no network requests.

The unauthenticated GitHub API allows 60 requests an hour. Without a cache a
researcher iterating on one target burns that budget on identical calls.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

DEFAULT_TTL_SECONDS = 24 * 3600


def cache_root() -> Path:
    override = os.environ.get("REGRESSION_HUNTER_CACHE")
    if override:
        return Path(override)
    return Path.home() / ".cache" / "regression-hunter"


def _path_for(namespace: str, key: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", key)
    return cache_root() / namespace / f"{safe}.json"


def load(namespace: str, key: str, ttl: int | None = DEFAULT_TTL_SECONDS):
    """Returns the cached value, or None when missing or older than ttl.
    ttl=None accepts any age (used for offline runs)."""
    path = _path_for(namespace, key)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if ttl is not None and time.time() - payload.get("stored_at", 0) > ttl:
        return None
    return payload.get("value")


def store(namespace: str, key: str, value) -> None:
    path = _path_for(namespace, key)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"stored_at": time.time(), "value": value}), encoding="utf-8")
    except OSError:
        pass  # a cache that cannot be written must never break a run
