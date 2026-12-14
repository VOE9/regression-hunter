"""Peer consensus: is this file the odd one out among its own siblings?

A bare "guard X is absent from file F" is weak: plenty of files have no
reason to call X. Three facts make it strong, and each is measured here:

1. Shape: F is the same kind of thing as the fixed file (same Go receiver
   type, same base class, same decorator family), so it plausibly serves
   requests the same way.
2. Consensus: most of F's peers already call X. When 7 of 8 handlers check
   access and one does not, the one is the lead.
3. Twin-ness: F does the same work as the fixed file (reads the same
   record, calls the same services) yet lacks the guard the fix added.

The score is a reading order for a human, not a probability of a bug.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .gitfix import extract_guard_tokens, extract_symbols, is_test_path, last_segment, looks_like_guard, symbol_present

_GO_RECEIVER_RE = re.compile(r"^func\s+\(\s*\w+\s+\*?([A-Za-z_]\w*)\s*\)", re.MULTILINE)
_EXTENDS_RE = re.compile(r"\bclass\s+\w+[^{\n]*?\bextends\s+([\w\\.]+)")
_PY_CLASS_RE = re.compile(r"^class\s+\w+\s*\(([^)]*)\)", re.MULTILINE)
_ANNOTATION_RE = re.compile(r"^\s*@(\w*(?:Controller|Resource|Path|Route|Mapping|Handler|View))\b", re.MULTILINE)
_ROUTER_RE = re.compile(r"\b(?:router|app|route|r|e|g)\.(?:get|post|put|patch|delete|all)\s*\(", re.IGNORECASE)

# Call names so common in every handler that sharing them says nothing.
_UBIQUITOUS = {
    "if", "for", "while", "switch", "return", "func", "function", "len", "append",
    "make", "new", "print", "printf", "sprintf", "errorf", "error", "json", "string",
    "int", "str", "isset", "array", "count", "get", "set", "map", "push", "log",
    "require", "include", "parse", "format", "trim", "strings", "fmt",
}

# Call-profile Jaccard similarity below which a peer is not a "twin" of the
# fixed file. Calibrated on Portainer: the real sibling regression
# (customtemplate_git_fetch.go) scores 0.36; the list endpoint scores 0.18.
TWIN_SIMILARITY = 0.30

NON_HANDLER_BASENAMES = {
    "handler.go", "handler.php", "utils.go", "utils.php", "helpers.go", "helpers.php",
    "types.go", "response.go", "responses.go", "routes.go", "router.go", "doc.go",
    "index.js", "index.ts", "__init__.py", "constants.go", "errors.go",
}


def handler_shape(text: str) -> frozenset[str]:
    """Tokens describing what kind of unit a file is. Empty when unknown."""
    tokens: set[str] = set()
    tokens.update(f"recv:{t}" for t in _GO_RECEIVER_RE.findall(text))
    tokens.update(f"extends:{t.split(chr(92))[-1].split('.')[-1]}" for t in _EXTENDS_RE.findall(text))
    for bases in _PY_CLASS_RE.findall(text):
        for base in bases.split(","):
            base = base.strip().split(".")[-1]
            if base and base not in {"object"}:
                tokens.add(f"pybase:{base}")
    tokens.update(f"annot:{t}" for t in _ANNOTATION_RE.findall(text))
    if _ROUTER_RE.search(text):
        tokens.add("router-calls")
    return frozenset(tokens)


def call_profile(text: str) -> set[str]:
    names: set[str] = set()
    for line in text.splitlines():
        for sym in extract_symbols(line):
            name = last_segment(sym)
            if len(name) > 2 and name.lower() not in _UBIQUITOUS:
                names.add(name)
    return names


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


@dataclass
class PeerVerdict:
    path: Path
    missing: list[str]
    peers_with_guard: int
    peer_total: int
    shape_match: bool | None  # None when the origin file's shape is unknown
    similarity: float
    score: float
    confidence: str
    best_guard: str = ""
    covered_by: str | None = None  # a class-wide guard that may make the per-unit one unnecessary


# Guards declared once for a whole class apply to every action in it, so a
# controller without the per-action check the fix added may still be safe.
# Validated on Kimai: UserController/TeamController carry
# #[IsGranted('view_user')] on the class and were false positives.
_CLASS_DECL_RE = re.compile(r"^\s*(?:(?:export|public|final|abstract|sealed|internal|open|data|readonly|default)\s+)*class\s+\w+", re.M)
_CLASS_ANNOTATION_RE = re.compile(
    r"^\s*(?:#\[\s*(?:IsGranted|Security|Authorize|Can)\b"                     # PHP attributes
    r"|\*?\s*@(?:IsGranted|Security)\b"                                       # PHP docblock annotations
    r"|@(?:PreAuthorize|Secured|RolesAllowed|PermitAll|UseGuards|Roles|Authorized|login_required|permission_required)\b"
    r"|@method_decorator\(\s*(?:login_required|permission_required|staff_member_required|user_passes_test)"
    r"|\[\s*Authorize\b)"                                                        # C#
)
_CLASS_BODY_GUARD_RE = re.compile(
    r"\$this->middleware\(\s*['\"](?:auth|can:|role:|permission:|verified)"   # Laravel constructor middleware
    r"|\$this->authorizeResource\("
    r"|permission_classes\s*=\s*[\[(](?!\s*(?:AllowAny|permissions\.AllowAny)\b)"  # DRF
    r"|\b(?:LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|AccessMixin)\b"
)


def class_level_guard(text: str) -> str | None:
    """The class-wide access control in `text`, if any, as a short label."""
    for m in _CLASS_DECL_RE.finditer(text):
        before = text[:m.start()].splitlines()[-12:]
        for line in reversed(before):
            stripped = line.strip()
            if not stripped:
                continue
            hit = _CLASS_ANNOTATION_RE.match(line)
            if hit:
                return stripped[:60]
            if not stripped.startswith(("#[", "@", "[", "*", "/*", "*/", "//")):
                break  # reached code that is not part of the class's preamble
    body = _CLASS_BODY_GUARD_RE.search(text)
    return body.group(0)[:60] if body else None


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def peer_files(origin: Path) -> list[Path]:
    """Source files next to `origin` with the same extension, minus tests
    and files that by convention hold routing tables or helpers."""
    if not origin.parent.is_dir():
        return []
    out = []
    for p in sorted(origin.parent.iterdir()):
        if p == origin or not p.is_file() or p.suffix.lower() != origin.suffix.lower():
            continue
        # Only the file name decides: peers share the fixed file's directory,
        # which is not a test directory, and the absolute path above the
        # clone (e.g. a folder called "tests") must not exclude everything.
        if is_test_path(p.name) or p.name.lower() in NON_HANDLER_BASENAMES:
            continue
        out.append(p)
    return out


_BRACE_LANGS = {".go", ".php", ".java", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".cs", ".kt", ".scala", ".rs"}


def _definition_re(name: str, suffix: str) -> re.Pattern:
    n = re.escape(name)
    if suffix == ".go":
        return re.compile(rf"^func\s*(?:\(\s*\w*\s*\*?(\w+)[^)]*\)\s*)?{n}\s*[\[(]", re.MULTILINE)
    if suffix == ".py":
        return re.compile(rf"^([ \t]*)(?:async\s+)?def\s+{n}\s*\(", re.MULTILINE)
    if suffix == ".rb":
        return re.compile(rf"^([ \t]*)def\s+(?:self\.)?{n}\b", re.MULTILINE)
    return re.compile(rf"(?:\bfunction\s+&?{n}\s*\(|^[ \t]*(?:[\w<>\[\],?]+\s+)*{n}\s*\([^;]*$)", re.MULTILINE)


def function_bodies(text: str, name: str, suffix: str) -> list[tuple[str, str]]:
    """(owner, body) for every definition of `name` in `text`. `owner` is
    the Go receiver type when known, else ''. Brace languages are cut at the
    matching close brace; Python/Ruby at the next line indented no deeper."""
    out: list[tuple[str, str]] = []
    for m in _definition_re(name, suffix).finditer(text):
        owner = m.group(1) if suffix == ".go" and m.groups() and m.group(1) else ""
        start = m.start()
        if suffix in _BRACE_LANGS:
            brace = text.find("{", m.end())
            if brace < 0:
                continue
            depth, i = 0, brace
            while i < len(text):
                ch = text[i]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            out.append((owner, text[start:i + 1]))
        else:
            indent = len(m.group(1).expandtabs()) if m.groups() and m.group(1) is not None else 0
            lines = text[start:].splitlines()
            body = [lines[0]]
            for line in lines[1:]:
                if line.strip() and len(line) - len(line.lstrip()) <= indent:
                    break
                body.append(line)
            out.append((owner, "\n".join(body)))
    return out


@dataclass
class FunctionVerdict:
    path: Path
    function: str
    owner: str
    missing: list[str]
    holders: int
    total: int
    score: float
    confidence: str
    similarity: float = 0.0
    other_guards: list[str] | None = None  # different checks found in (or one call below) the function


# Same-named functions are twins only if they also do similar work: Snipe-IT's
# PredefinedKitsController::storeLicense (attach a licence to a kit) and
# CheckoutRequest::storeLicense (request a licence) share a name and nothing else.
FUNCTION_TWIN_SIMILARITY = 0.20
_LOCAL_CALL_RE = re.compile(r"(?:\$this->|\bself\.|\bthis\.)(\w+)\s*\(")


def _with_local_helpers(text: str, body: str, suffix: str) -> str:
    """`body` plus the bodies of methods it calls on its own object, one
    level deep: a one-line action that delegates to `$this->createRequestFor()`
    is checked together with that helper."""
    extra = []
    for name in dict.fromkeys(_LOCAL_CALL_RE.findall(body)):
        extra += [b for _, b in function_bodies(text, name, suffix)]
    return "\n".join([body] + extra)


def _guard_calls(body: str) -> set[str]:
    found: set[str] = set()
    for line in body.splitlines():
        for t in extract_guard_tokens(line):
            if looks_like_guard(t):
                found.add(t)
    return found


def assess_function_peers(origin: Path, function: str, guards: list[str]) -> list[FunctionVerdict]:
    """Every same-named function in the fixed file's directory, checked for
    the guards the fix added to `function`.

    This is the finest-grained comparison the tool makes: "the fix rejected
    link shares in Team.CanUpdate; Bot.CanUpdate, next door, still does not"."""
    suffix = origin.suffix.lower()
    files = [origin] + [p for p in peer_files(origin)]
    bodies: list[tuple[Path, str, str]] = []
    for f in files:
        for owner, body in function_bodies(_read(f), function, suffix):
            bodies.append((f, owner, body))
    if len(bodies) < 2:
        return []
    holders = {g: sum(1 for _, _, b in bodies if symbol_present(b, g)) for g in guards}
    total = len(bodies)
    guard_names = {last_segment(g) for g in guards}
    reference = [b for f, _, b in bodies if f == origin and any(symbol_present(b, g) for g in guards)]
    reference_calls = set().union(*(call_profile(b) for b in reference)) - guard_names if reference else set()
    texts = {f: _read(f) for f in {f for f, _, _ in bodies}}
    verdicts: list[FunctionVerdict] = []
    for f, owner, body in bodies:
        if f == origin:
            continue  # the fixed file itself is the reference, never a candidate
        expanded = _with_local_helpers(texts[f], body, suffix)
        missing = [g for g in guards if not symbol_present(expanded, g)]
        if not missing:
            continue
        similarity = jaccard(reference_calls, call_profile(body) - guard_names)
        others = sorted(g for g in _guard_calls(expanded) if last_segment(g) not in guard_names)
        best = max(holders[g] for g in missing)
        consensus = best / max(total - 1, 1)
        missing_fraction = len(missing) / len(guards)
        score = 0.55 * min(consensus, 1.0) + 0.45 * missing_fraction
        confidence = "high" if consensus >= 0.6 and missing_fraction >= 0.5 else (
            "medium" if consensus >= 0.25 else "low")
        if confidence == "high" and similarity < FUNCTION_TWIN_SIMILARITY:
            confidence = "medium"
        if others:
            # A different check is there; it may well be equivalent.
            confidence = {"high": "medium", "medium": "low"}.get(confidence, "low")
            score *= 0.6
        verdicts.append(FunctionVerdict(f, function, owner, missing, best, total, score, confidence,
                                        similarity, others or None))
    verdicts.sort(key=lambda v: -v.score)
    return verdicts


ROUTER_BASENAMES = {
    "router.go", "routes.go", "route.go", "routes.php", "web.php", "api.php", "urls.py",
    "routes.py", "router.py", "routes.js", "routes.ts", "router.js", "router.ts", "routes.rb",
}


_MUTATING_ROUTE_RE = re.compile(
    r"\.(?:POST|PUT|PATCH|DELETE|post|put|patch|delete|destroy|update|store)\s*\(|"
    r"Route::(?:post|put|patch|delete|resource|apiResource)\s*\(|"
    r"methods\s*=\s*\[[^\]]*(?:POST|PUT|PATCH|DELETE)"
)


# A POST route whose handler is named GetX/PreviewX/AnalyzeX is a read that
# takes a body (nginx-ui: POST crypto/public_key -> GetPublicKey).
_ROUTE_CALL_RE = re.compile(r"\.(POST|PUT|PATCH|DELETE|post|put|patch|delete)\s*\(([^\n]*)\)")
_READ_HANDLER_RE = re.compile(
    r"^(?:get|list|show|index|view|read|fetch|preview|analy[sz]e|search|query|test|check|validate|"
    r"format|build|tokeni[sz]e|render|export|download|count|stat|recommend)", re.I)


def registers_mutation(text: str) -> bool:
    """Whether a route table registers at least one state-changing route."""
    calls = _ROUTE_CALL_RE.findall(text)
    if not calls:
        return _MUTATING_ROUTE_RE.search(text) is not None
    for _, args in calls:
        handler = re.findall(r"[A-Za-z_]\w*", args.split(",")[-1])
        if not handler or not _READ_HANDLER_RE.match(handler[-1]):
            return True
    return False


def is_router_file(path: Path) -> bool:
    return path.name.lower() in ROUTER_BASENAMES


def assess_router_peers(origin: Path, guards: list[str]) -> list[PeerVerdict]:
    """When the fix guarded a route table (router.go, urls.py, routes.php),
    its peers are the route tables of the neighbouring modules, e.g. every
    api/*/router.go, not the handlers beside it. A module whose router
    lacks the middleware most other routers now apply is the lead."""
    parent = origin.parent.parent
    peers = [p for p in sorted(parent.glob(f"*/{origin.name}")) if p != origin and p.is_file()]
    if not peers:
        return []
    texts = {p: _read(p) for p in peers}
    holders = {g: sum(1 for t in texts.values() if symbol_present(t, g)) + 1 for g in guards}
    family = len(peers) + 1
    verdicts: list[PeerVerdict] = []
    for peer, text in texts.items():
        missing = [g for g in guards if not symbol_present(text, g)]
        if not missing:
            continue
        best_guard = max(missing, key=lambda g: holders[g])
        consensus = holders[best_guard] / max(family - 1, 1)
        missing_fraction = len(missing) / len(guards)
        score = 0.65 * min(consensus, 1.0) + 0.35 * missing_fraction
        # Whether a module's routes need the guard is a design question the
        # tool cannot answer, so only overwhelming consensus reaches high.
        confidence = "high" if consensus >= 0.75 and family >= 4 else "medium" if consensus >= 0.3 else "low"
        if not registers_mutation(text):
            # A route table that only registers reads rarely needs a guard
            # added for state-changing routes (validated on nginx-ui: all
            # four read-only routers flagged were false positives).
            confidence, score = "low", score * 0.5
        verdicts.append(PeerVerdict(peer, missing, holders[best_guard], family, None, 0.0, score,
                                    confidence, best_guard))
    verdicts.sort(key=lambda v: -v.score)
    return verdicts


def assess_peers(origin: Path, guards: list[str]) -> list[PeerVerdict]:
    """Scores every peer of `origin` that lacks at least one guard."""
    origin_text = _read(origin)
    origin_shape = handler_shape(origin_text)
    origin_calls = call_profile(origin_text) - {last_segment(g) for g in guards}
    peers = peer_files(origin)
    texts = {p: _read(p) for p in peers}

    # How many files in the family use each guard. The fixed file counts as a
    # holder by definition: the fix commit put the guard there.
    holders = {g: sum(1 for t in texts.values() if symbol_present(t, g)) + 1 for g in guards}
    family = len(peers) + 1

    verdicts: list[PeerVerdict] = []
    for peer, text in texts.items():
        missing = [g for g in guards if not symbol_present(text, g)]
        if not missing:
            continue
        shape = handler_shape(text)
        shape_match = None if not origin_shape else bool(shape & origin_shape)
        similarity = jaccard(origin_calls, call_profile(text) - {last_segment(g) for g in guards})
        # Consensus for the best-supported missing guard, excluding the peer itself.
        best_holders = max(holders[g] for g in missing)
        consensus = best_holders / max(family - 1, 1)
        missing_fraction = len(missing) / len(guards)

        score = 0.40 * min(similarity / 0.5, 1.0) + 0.35 * min(consensus, 1.0) + 0.25 * missing_fraction
        if shape_match is False:
            score *= 0.5  # a different kind of unit: weak lead even if similar
        confidence = "high" if score >= 0.6 else "medium" if score >= 0.4 else "low"
        if confidence == "high" and similarity < TWIN_SIMILARITY:
            # High needs a twin: a file doing the same work as the fixed one.
            # Without it, a collection endpoint (list, search) that never
            # needed a per-record check would rank as high on consensus alone.
            confidence = "medium"
        best_guard = max(missing, key=lambda g: holders[g])
        covered_by = class_level_guard(text)
        if covered_by:
            confidence, score = "low", score * 0.3
        verdicts.append(PeerVerdict(peer, missing, best_holders, family, shape_match, similarity, score,
                                    confidence, best_guard, covered_by))
    verdicts.sort(key=lambda v: -v.score)
    return verdicts
