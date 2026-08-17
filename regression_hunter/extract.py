"""
Extracts a best-effort "fix signature" from an advisory's own text.

This is deliberately a heuristic, keyword/regex-based extractor, not a
semantic parser — advisory bodies are free-form prose written by different
people. The goal is not perfect precision; it is to seed the sibling
search in siblings.py with SOMETHING concrete enough to search for, while
staying honest that every extraction here is a guess a human must verify.
"""
from __future__ import annotations

import re

from .models import Advisory, FixSignature

# Identifiers containing any of these (case-insensitive) substrings are
# treated as plausible "protective symbols" — the kind of call a fix adds
# to gate access to a resource. This list is intentionally broad and
# cross-language (Go/PHP/Java/Python/JS naming conventions all show up in
# real advisories seen during this tool's own development against
# Portainer, Gitea, and a Laravel/Coolify-style codebase).
PROTECTIVE_KEYWORDS = [
    "authoriz", "permission", "canaccess", "hasaccess", "policy", "guard",
    "checktoken", "publiconly", "forbidden", "denied", "scope", "acl",
    "ownedby", "currentteam", "reqtoken", "reqadmin", "isadmin",
    "resourcecontrol", "validate", "canedit", "authenticate", "gate::",
    "middleware", "rejectpublic", "requirepermission",
]

SOURCE_EXTENSIONS = (
    ".go", ".php", ".java", ".py", ".js", ".ts", ".rb", ".cs", ".kt",
)

# A file-path-looking token: at least one '/' or the string ends in a known
# source extension, optionally followed by :line or :line-line.
_FILE_PATH_RE = re.compile(
    r"[`]?((?:[\w.-]+/)+[\w.-]+\.(?:go|php|java|py|js|ts|rb|cs|kt))(?::\d+(?:-\d+)?)?[`]?"
)
_CODE_FENCE_RE = re.compile(r"```(?:\w+)?\r?\n(.*?)```", re.DOTALL)
_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_.:>\->]*)\s*\(")

_STOPWORDS = {
    "this", "that", "with", "from", "into", "does", "when", "which", "have",
    "been", "were", "their", "would", "could", "should", "about", "there",
    "other", "another", "still", "after", "before", "through", "returns",
    "gitea", "portainer", "coolify",  # project names aren't useful topic words
}


def extract_file_paths(text: str) -> list[str]:
    seen: list[str] = []
    for match in _FILE_PATH_RE.finditer(text):
        path = match.group(1)
        if path not in seen:
            seen.append(path)
    return seen


def extract_code_blocks(text: str) -> list[str]:
    return [m.group(1) for m in _CODE_FENCE_RE.finditer(text)]


def extract_protective_symbols(code_blocks: list[str]) -> list[str]:
    found: set[str] = set()
    for block in code_blocks:
        for call in _CALL_RE.finditer(block):
            identifier = call.group(1)
            lowered = identifier.lower()
            if any(kw in lowered for kw in PROTECTIVE_KEYWORDS):
                found.add(identifier)
    return sorted(found)


def extract_resource_keywords(advisory: Advisory) -> list[str]:
    text = f"{advisory.summary} {advisory.description[:500]}"
    words = re.findall(r"[A-Za-z][A-Za-z_-]{3,}", text)
    keywords: list[str] = []
    for word in words:
        lowered = word.lower()
        if lowered in _STOPWORDS:
            continue
        if lowered not in keywords:
            keywords.append(lowered)
    return keywords[:15]  # keep it focused; the first ~15 content words of a summary carry the topic


def build_fix_signature(advisory: Advisory) -> FixSignature:
    full_text = f"{advisory.summary}\n\n{advisory.description}"
    file_paths = extract_file_paths(full_text)
    code_blocks = extract_code_blocks(full_text)
    protective_symbols = extract_protective_symbols(code_blocks)
    resource_keywords = extract_resource_keywords(advisory)

    return FixSignature(
        advisory=advisory,
        protective_symbols=protective_symbols,
        origin_file=file_paths[0] if file_paths else None,
        origin_snippet=code_blocks[-1] if code_blocks else None,  # the LAST fenced block in a
        # well-written advisory is conventionally the "fixed"/secure version, per every real
        # advisory examined while building this tool (vulnerable snippet shown first, fix second)
        resource_keywords=resource_keywords,
    )
