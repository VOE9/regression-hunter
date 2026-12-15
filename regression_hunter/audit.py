"""Audit mode: find the handler that skips the check its neighbours make,
without any published advisory to start from.

The advisory-driven mode learns a guard from a fix commit. Audit mode
learns it from the code itself: in a directory of request handlers, the
access check that most of them make is the project's own convention, and a
handler that reads an object by id yet makes no check at all is the odd one
out. This is the same peer-consensus idea, seeded by the majority instead
of by a fix.

Output is a reading list for a human, never a finding.
"""
from __future__ import annotations

import re
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .consensus import (
    _BRACE_LANGS, _NOT_METHOD, _guard_calls, _is_reachable, _read, _with_local_helpers,
    class_level_guard, function_bodies, method_names,
)
from .gitfix import is_source_file, is_test_path, last_segment, looks_like_guard

# Directories that hold no server-side request handling worth auditing.
SKIP_DIR_PARTS = {
    "vendor", "node_modules", "third_party", "thirdparty", "external", "migrations", "migration",
    "dist", "build", "public", "static", "assets", "docs", "doc", "examples", "example", "e2e",
    "mocks", "mock", "testdata", "fixtures", "seeders", "seeds", "database", "locale", "locales",
    "i18n", "translations", "frontend", "client", "ui", "web", "www", "storybook", "scripts",
    "tools", "hack", "generated", "gen", ".github",
}

# A directory needs this many handlers before its majority means anything.
MIN_GROUP = 4
# Share of a directory's handlers that must make a check for it to be the convention.
DOMINANCE = 0.6

# --- Which functions are request handlers ---------------------------------

_GO_CONTEXT_PARAM_RE = re.compile(
    r"\*fastglue\.Request\b|\*gin\.Context\b|echo\.Context\b|\*fiber\.Ctx\b"
    r"|\*fasthttp\.RequestCtx\b|\*chi\.Context\b|\bhuma\.Context\b|\*web\.Context\b"
)
_PY_ROUTE_DECORATOR_RE = re.compile(
    r"^\s*@[\w.]*\.(?:get|post|put|patch|delete|route|api_route|websocket)\s*\("
    r"|^\s*@(?:api_view|action|route|expose|view_config)\b", re.M)
_PY_REQUEST_PARAM_RE = re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b", re.M)
_JAVA_ROUTE_ANNOTATION_RE = re.compile(
    r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|@(?:GET|POST|PUT|PATCH|DELETE)\b|@Route\b"
    r"|@Path\b|@Route\(|@Endpoint\b")
_JAVA_HANDLER_PARAM_RE = re.compile(
    r"\(\s*(?:final\s+)?(?:Context|RoutingContext|HttpServletRequest|ServerRequest|HttpExchange|"
    r"ServerWebExchange|Request)\s+\w+")
_CS_ROUTE_ATTR_RE = re.compile(r"\[\s*(?:Http(?:Get|Post|Put|Patch|Delete)|Route)\b")
_PHP_ROUTE_ATTR_RE = re.compile(r"#\[\s*Route\b|@Route\(")
_PHP_MAGIC = {"__construct", "__destruct", "__get", "__set", "__call", "__invoke", "__toString", "middleware"}


def _preamble(text: str, start: int) -> str:
    """Decorator/annotation/attribute lines directly above a definition."""
    lines = text[:start].splitlines()
    out: list[str] = []
    for line in reversed(lines[-15:]):
        s = line.strip()
        if not s:
            if out:
                break
            continue
        if s.startswith(("@", "#[", "[", "*", "/**", "*/", "//", ")", "]", "})", "},")) or (out and s.endswith((",", "(", "{"))):
            out.append(line)
            continue
        break
    return "\n".join(reversed(out))


def _is_handler(path: Path, name: str, preamble: str, body: str) -> bool:
    suffix = path.suffix.lower()
    head = body.split("{", 1)[0] if suffix in _BRACE_LANGS else body.split("\n", 1)[0]
    if suffix == ".go":
        params, _, returns = head.partition(")") if not head.lstrip().startswith("func (") else \
            head.split(")", 1)[1].partition(")")
        if _GO_CONTEXT_PARAM_RE.search(params):
            return True
        if "http.ResponseWriter" in params:
            return "*http.Request" in params
        # A bare *http.Request is a handler only when it answers the request
        # (lxd: `func f(d *Daemon, r *http.Request) response.Response`), not
        # a helper that parses it (`Validate(r *http.Request) error`).
        return "*http.Request" in params and bool(
            re.match(r"\s*\*?(?!http\.)(?:\w+\.)?(?:Response|HandlerError)\b", returns))
    if suffix == ".py":
        if _PY_ROUTE_DECORATOR_RE.search(preamble):
            return True
        return bool(_PY_REQUEST_PARAM_RE.match(body)) and ("view" in path.stem.lower() or "api" in path.stem.lower())
    if suffix in {".java", ".kt", ".scala"}:
        return bool(_JAVA_ROUTE_ANNOTATION_RE.search(preamble) or _JAVA_HANDLER_PARAM_RE.search(head))
    if suffix == ".cs":
        return bool(_CS_ROUTE_ATTR_RE.search(preamble))
    if suffix == ".php":
        if _PHP_ROUTE_ATTR_RE.search(preamble):
            return True
        if name == "__invoke":
            # Single-action controllers (Hi.Events' app/Http/Actions/*/FooAction.php).
            return bool(re.search(r"(?:Action|Controller)$", path.stem)) or "/Actions/" in path.as_posix()
        if name in _PHP_MAGIC or name.startswith("__"):
            return False
        return path.stem.endswith("Controller") and bool(re.search(r"\bpublic\s+function\b", head))
    return False


# --- What a handler does ---------------------------------------------------

# The handler acts on one object named in the request: a route variable,
# a path parameter, an `$id` argument. A handler that does this without the
# check its neighbours make is the classic insecure direct object reference.
_OBJECT_REF_RE = re.compile(
    r"(?:RouteVariable|Param|PathParam|PathValue|path_param|Query|Get|Input|input|getAttribute|route|params|args|"
    r"query_params|kwargs|getPathParam|pathParam)\w*\s*[(\[]\s*(?:\w+\s*,\s*)?['\"](?:\w*[_-])?(?:id|uuid|guid|slug|key|name)['\"]"
    r"|\{(?:\w*[_-])?(?:id|uuid|Id)\}"
    r"|[(,]\s*(?:int\s+|string\s+|\?int\s+)?\$\w*(?:id|Id|uuid)\b"
    r"|[(,]\s*\w*(?:_id|Id|uuid)\s*:\s*(?:int|str|UUID|string)"
    r"|[(,]\s*(?:id|uuid|pk|slug)\s*:\s*(?:int|str|UUID|string)"
    r"|@(?:PathVariable|PathParam)\b"
    r"|[(,]\s*(?!\w*Request\b)(?:[A-Z]\w+)\s+\$\w+\s*[,)]",  # PHP route-model binding: (Project $project)
)
_COLLECTION_NAME_RE = re.compile(
    r"^(?:list|index|search|all|count|create|store|new|add|register|login|logout|signup|health|ping|"
    r"version|status|options|metrics|readiness|liveness|callback|webhook|oauth|auth|public|setup|install|"
    r"select|autocomplete|lookup|typeahead|suggest)",
    re.I)
_ADMIN_GATE_RE = re.compile(r"admin|superuser|super_user|staff|role-check:", re.I)
_SELF_SCOPE_RE = re.compile(r"profile|current_?user|^me$|^me_|_me$|^getMe|account|password|preference|menu|"
                            r"^my[A-Z_]|^own[A-Z_]|^self", re.I)
# Sign-in flows are public by design wherever they sit.
_PUBLIC_FLOW_RE = re.compile(r"public|anonymous|guest|unauthenticated|sso|discover|login|logout|sign_?in|sign_?up|webauthn|passkey|forgot|reset_?password|"
                             r"password_?reset|verify_?email|oauth|saml|oidc|callback", re.I)
# GetChannels, get_notes: a list endpoint that filters by caller, not a per-object read.
_PLURAL_GET_RE = re.compile(r"^(?:get|fetch|load)_?[A-Za-z]*[a-rt-z]s$", re.I)
_DROPDOWN_RE = re.compile(r"select_?list|autocomplete|typeahead|dropdown", re.I)
_FILTER_GUARD_RE = re.compile(
    r"\b((?:[Gg]et|[Ll]ist|[Ff]ilter|[Ff]ind|[Ss]cope|[Ll]oad)_?\w*?(?:Accessible|Authori[sz]ed|Visible|Permitted|"
    r"accessible|authori[sz]ed|visible|permitted)\w*)\s*\(")
_DEPENDS_RE = re.compile(r"\b(?:Depends|Security)\(\s*([A-Za-z_]\w*)")


def handler_guards(text: str, body: str, preamble: str, suffix: str) -> set[str]:
    """Guard tokens a handler uses: in its body, two calls down into its own
    helpers (and, for PHP, the traits its class uses), in its decorators, and
    in FastAPI `Depends(...)` parameters. Snipe-IT's `adjustQuantity` calls
    `adjustQuantityAsJson`, which calls `runAdjustQuantity`, which authorizes."""
    expanded = _with_local_helpers(text, _with_local_helpers(text, body, suffix), suffix)
    found = _guard_calls(expanded + "\n" + preamble)
    # Filtering to what the caller may see is a check too: windshift's
    # GetAccessibleWorkspaceIDs, Portainer's FilterAuthorizedStacks.
    for name in _FILTER_GUARD_RE.findall(expanded):
        found.add(f"filter:{name}")
    for dep in _DEPENDS_RE.findall(body.split(":\n", 1)[0] if suffix == ".py" else body):
        if looks_like_guard(dep) or re.search(r"user|admin|auth|current|verified|owner|perm", dep, re.I):
            found.add(f"depends:{dep}")
    return found


# `k8serrors.IsForbidden(err)` classifies an error returned by someone else;
# it is not this handler deciding anything.
_ERROR_CLASSIFIER_RE = re.compile(r"^Is(?:Forbidden|Unauthori[sz]ed|Denied|NotAllowed|PermissionDenied)$")


_AUTHN_TOKEN_RE = re.compile(
    r"^(?:depends:)?(?:get_)?(?:current|verified|active|authenticated|logged_in)_?(?:active_)?user$"
    r"|^@?(?:login_required|jwt_required|authenticated|auth_required|requires_auth)$"
    r"|^require(?:Login|Auth|Authentication|User|SignedIn)$", re.I)


# Checks on the request's shape, not the caller's rights: Craft's
# requirePostRequest(), requireAcceptsJson(), CSRF and rate limits.
_NOT_ACCESS_RE = re.compile(
    r"^require(?:Post|Get|Put|Patch|Delete|Ajax|Json|AcceptsJson|Cp|Site|Token|Secure)?Request$"
    r"|^requireAcceptsJson$|^(?:verify|check|validate)_?csrf\w*$|^requireCsrf\w*$|^throttle\w*$", re.I)


def _is_authn_only(token: str) -> bool:
    """Being signed in is not being allowed: `Depends(get_verified_user)` on
    every route says nothing about whose note this is."""
    name = token.removeprefix("depends:")
    return bool(_AUTHN_TOKEN_RE.match(token) or _AUTHN_TOKEN_RE.match(last_segment(name))
                or _AUTHN_ONLY_RE.match(last_segment(name)))


def _norm(token: str) -> str:
    """Guards compared by name: `authorization.UserCanAccessResource` and
    `UserCanAccessResource` are the same check."""
    if token.startswith("depends:"):
        return token
    if token.startswith(("deny:", "type-check:", "owner-check:", "role-check:")):
        return token
    return last_segment(token)


# Tokens that only shape the refusal (`httperror.Forbidden(...)`,
# `ErrUnauthorized`) say a handler can refuse, not what it checks. A
# directory whose only convention is such a token is weak evidence.
_RESPONSE_TOKEN_RE = re.compile(r"(?:Forbidden|Denied|Unauthori[sz]ed|NotAllowed)\w*$|^abort$", re.I)


def is_weak(token: str) -> bool:
    return token.startswith("deny:") or bool(_RESPONSE_TOKEN_RE.search(last_segment(token)))


# Wrappers and middleware on the line that registers a route:
# `h.Handle("/x", bouncer.AdminAccess(httperror.LoggerHandler(h.x)))`,
# `Route::get(...)->middleware('can:edit')`, `@router.get(..., dependencies=[Depends(admin)])`.
_ROUTE_LINE_RE = re.compile(r"Handle(?:Func|r)?\(|PathPrefix\(|\.(?:GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Any|Handle|Methods|"
                            r"get|post|put|patch|delete|add_api_route|add_url_rule)\(|Route::|::class|path\(|re_path\(|url\(")
_ROUTE_GUARD_WORD_RE = re.compile(r"admin|restrict|authori[sz]|permission|role|owner|policy|can[:_A-Z]|"
                                  r"privilege|rbac|acl|\w+Access$", re.I)
# Authentication alone says who the caller is, not what they may touch.
_AUTHN_ONLY_RE = re.compile(r"^(?:Authenticated|Authenticate|Auth|Public|Logged|Login|Session|Jwt|Token)\w*Access$|"
                            r"^(?:Authenticated|IsAuthenticated|LoginRequired|login_required|RequireAuth\w*|AuthRequired)$", re.I)


def _guard_words(text: str, exclude: str) -> list[str]:
    out = []
    for ident in re.findall(r"([A-Za-z_][\w.]*)", text) + re.findall(r"['\"]((?:can|role|permission|authorize|admin|superuser)[:\w.-]*)['\"]", text):
        word = ident.split(".")[-1]
        if word == exclude or _AUTHN_ONLY_RE.match(word):
            continue
        if (looks_like_guard(word) or _ROUTE_GUARD_WORD_RE.search(word)) and ident not in out:
            out.append(ident)
    return out


def _grep_word(repo: Path, name: str) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(repo), "grep", "-n", "-w", "-I", "-e", name],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    return out.stdout.splitlines()


_FILE_LINES: dict[str, list[str]] = {}


def _enclosing_middleware(repo: Path, path: str, lineno: int, name: str) -> list[str]:
    """Middleware declared on the route groups that enclose a route, found
    by walking up to each less-indented line:
    `Route::group(['middleware' => ['auth', 'authorize:superuser']], function () {`."""
    if path not in _FILE_LINES:
        _FILE_LINES[path] = _read(repo / path).splitlines()
    lines = _FILE_LINES[path]
    if not (0 < lineno <= len(lines)):
        return []
    indent = len(lines[lineno - 1]) - len(lines[lineno - 1].lstrip())
    found: list[str] = []
    for i in range(lineno - 2, -1, -1):
        line = lines[i]
        if not line.strip():
            continue
        cur = len(line) - len(line.lstrip())
        if cur >= indent:
            continue
        indent = cur
        # The group header may span a few lines above its `function () {`.
        header = "\n".join(lines[max(0, i - 3):i + 1])
        if re.search(r"middleware|can:|authorize|permission|Depends|Group\(", header):
            found += _guard_words(header, name)
        if cur == 0:
            break
    return found


def route_guards(repo: Path, name: str, rel: str) -> list[str]:
    """Guard-looking wrappers on the lines that register `name` as a route."""
    found: list[str] = []
    for hit in _grep_word(repo, name)[:200]:
        path, _, rest = hit.partition(":")
        _, _, line = rest.partition(":")
        if is_test_path(path) or not _ROUTE_LINE_RE.search(line) or re.search(rf"\b(?:func|def|function)\b[^(]*\b{name}\s*\(", line):
            continue
        words = _guard_words(line, name)
        lineno = int(rest.partition(":")[0] or 0)
        words += _enclosing_middleware(repo, path, lineno, name)
        # Middleware attached to the sub-router the route is registered on:
        # `adminRouter.Use(bouncer.AdminAccess)`, `g := r.Group("/x", AuthRequired(), RequireAdmin())`.
        recv = re.match(r"\s*(\w+)\.\w+\(", line)
        if recv and recv.group(1) not in {"r", "router", "app", "e", "h", "handler", "Route"}:
            try:
                src = (repo / path).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                src = ""
            var = re.escape(recv.group(1))
            for m in re.finditer(rf"^\s*{var}\.Use\(([^\n]*)|^\s*{var}\s*:?=\s*([^\n]*)", src, re.M):
                words += _guard_words(m.group(1) or m.group(2) or "", name)
        for w in words:
            if w not in found:
                found.append(w)
    return found


@dataclass
class Handler:
    path: Path
    rel: str
    name: str
    line: int
    guards: set[str]
    object_ref: bool
    covered_by: str | None
    authn: bool = False  # signed-in is required (stripped from guards: it is not authorization)


@dataclass
class AuditLead:
    file_path: str
    function: str
    line: int
    missing: list[str]          # the directory's conventional guards this handler lacks
    holders: int                # handlers in the group that make the check
    group_total: int
    group: str
    score: float
    confidence: str
    other_guards: list[str] = field(default_factory=list)
    route_guards: list[str] = field(default_factory=list)
    object_ref: bool = False
    rationale: str = ""
    examples: list[str] = field(default_factory=list)  # handlers that do make the check


def _tracked_files(repo: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=120)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        pass
    return [p.relative_to(repo).as_posix() for p in repo.rglob("*") if p.is_file()]


def _skipped(rel: str) -> bool:
    parts = rel.lower().split("/")
    return any(p in SKIP_DIR_PARTS for p in parts[:-1]) or is_test_path(rel)


# A name used as a value, not called: `LoggerHandler(h.inspect)`, `r.GET("/x", inspect)`.
_VALUE_REF_RE = re.compile(r"(?:\.|[(,]\s*)([A-Za-z_]\w*)\b(?!\s*[\[(\w])")


_PHP_TRAIT_USE_RE = re.compile(r"^\s*use\s+([\w\\]+(?:\s*,\s*[\w\\]+)*)\s*;", re.M)
_PHP_FORM_REQUEST_RE = re.compile(r"[(,]\s*(?:\\?[\w\\]*\\)?(\w+Request)\s+\$\w+")


def _php_context(text: str, index: dict[str, str], repo: Path) -> str:
    """The class's own text plus the traits it uses: helpers often live there."""
    cls = re.search(r"\bclass\s+\w+", text)
    if not cls:
        return text
    extra = []
    for m in _PHP_TRAIT_USE_RE.finditer(text, cls.end()):
        for name in m.group(1).split(","):
            rel = index.get(name.strip().split("\\")[-1])
            if rel:
                extra.append(_read(repo / rel))
    return "\n".join([text] + extra)


def _form_request_guards(body: str, index: dict[str, str], repo: Path, cache: dict[str, bool]) -> set[str]:
    """Laravel FormRequest parameters authorize before the action runs, when
    their `authorize()` does more than `return true`."""
    found = set()
    head = body.split("{", 1)[0]
    for name in _PHP_FORM_REQUEST_RE.findall(head):
        if name == "Request":
            continue
        if name not in cache:
            src = _read(repo / index[name]) if name in index else ""
            auth = function_bodies(src, "authorize", ".php") if src else []
            cache[name] = bool(auth) and not re.search(r"\{\s*return\s+true\s*;\s*\}\s*$", auth[0][1])
        if cache[name]:
            found.add(f"formrequest:{name}")
    return found


_CRAFT_ANON_RE = re.compile(r"\$allowAnonymous\s*=\s*(\[[^\]]*\]|true|self::ALLOW_ANONYMOUS_\w+|[\w:|\s]+);", re.I)


def _craft_anonymous(text: str):
    """Craft CMS / Yii: actions a controller declares public on purpose."""
    m = _CRAFT_ANON_RE.search(text)
    if not m:
        return set()
    val = m.group(1)
    if not val.startswith("["):
        return True if "true" in val.lower() or "ALLOW_ANONYMOUS" in val else set()
    return set(re.findall(r"['\"]([\w-]+)['\"]", val))


def _craft_action_id(name: str) -> str:
    """actionRefreshTokens -> refresh-tokens"""
    base = name[6:] if name.startswith("action") else name
    return re.sub(r"(?<!^)(?=[A-Z])", "-", base).lower()


def collect_handlers(repo: Path, paths: list[str] | None = None) -> list[Handler]:
    handlers: list[Handler] = []
    go_values: set[str] = set()
    tracked = paths if paths is not None else _tracked_files(repo)
    php_index = {Path(r).stem: r for r in tracked if r.endswith(".php") and not _skipped(r)}
    form_cache: dict[str, bool] = {}
    for rel in tracked:
        if not is_source_file(rel) or _skipped(rel):
            continue
        path = repo / rel
        suffix = path.suffix.lower()
        if suffix in {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".rb", ".rs"}:
            continue  # inline route closures and before_action filters need their own reader
        text = _read(path)
        if not text or len(text) > 400_000:
            continue
        if suffix == ".go":
            go_values.update(_VALUE_REF_RE.findall(text))
        covered = class_level_guard(text)
        anonymous = _craft_anonymous(text) if suffix == ".php" else set()
        context = _php_context(text, php_index, repo) if suffix == ".php" else text
        for name in method_names(text, suffix):
            if name in _NOT_METHOD:
                continue
            for _, body in function_bodies(text, name, suffix)[:1]:
                start = text.find(body)
                preamble = _preamble(text, start) if start >= 0 else ""
                if not _is_handler(path, name, preamble, body) or not _is_reachable(name, body, suffix):
                    continue
                if anonymous and (anonymous is True or _craft_action_id(name) in anonymous):
                    continue  # declared public on purpose: `$allowAnonymous = ['refresh-tokens']`
                line = text.count("\n", 0, start) + 1 if start >= 0 else 0
                raw = {_norm(t) for t in handler_guards(context, body, preamble, suffix)}
                if suffix == ".php":
                    raw |= _form_request_guards(body, php_index, repo, form_cache)
                authn = any(_is_authn_only(g) for g in raw)
                guards = {g for g in raw if not _ERROR_CLASSIFIER_RE.match(g) and not _is_authn_only(g)
                          and not _NOT_ACCESS_RE.match(g)}
                shown = f"{path.stem}::__invoke" if name == "__invoke" else name
                handlers.append(Handler(path, rel, shown, line, guards,
                                        bool(_OBJECT_REF_RE.search(preamble + "\n" + body)), covered, authn))
    # A Go function that is only ever called (`respondFromCache(w, ...)`) is
    # a helper of the real handler, not a route of its own.
    return [h for h in handlers if not h.rel.endswith(".go") or h.name in go_values]


def _group_key(h: Handler) -> str:
    # One directory of handlers is one family (Portainer's
    # api/http/handler/customtemplates/); a single large controller file is
    # also a family on its own when its directory mixes unrelated modules.
    return str(Path(h.rel).parent.as_posix())


def audit(repo: Path, paths: list[str] | None = None) -> list[AuditLead]:
    handlers = collect_handlers(repo, paths)
    groups: dict[str, list[Handler]] = defaultdict(list)
    by_file: dict[str, list[Handler]] = defaultdict(list)
    for h in handlers:
        groups[_group_key(h)].append(h)
        by_file[h.rel].append(h)
    # A large file is a family of its own (Java *Api classes, Laravel
    # controllers) when its directory mixes several handler files.
    for rel, members in by_file.items():
        if len(members) >= MIN_GROUP and len({m.rel for m in groups[_group_key(members[0])]}) > 1:
            groups[f"{rel}#file"] = members

    # A controller with enough actions of its own is judged against its own
    # convention first; the directory's says less about it (Snipe-IT's
    # Controllers/ mixes 40 controllers with different policies).
    leads: dict[tuple[str, str], AuditLead] = {}
    for key, members in groups.items():
        if len(members) < MIN_GROUP:
            continue
        counts = Counter(g for h in members for g in h.guards)
        total = len(members)
        dominant = [g for g, n in counts.most_common() if n >= max(3, DOMINANCE * total)]
        if not dominant:
            continue
        strong = [g for g in dominant if not is_weak(g)]
        for h in members:
            if h.guards & set(dominant) or any(g.startswith("formrequest:") for g in h.guards):
                continue  # a FormRequest that authorizes is the same check, made earlier
            best = strong[0] if strong else dominant[0]
            holders = counts[best]
            consensus = holders / max(total - 1, 1)
            others = sorted(h.guards - set(dominant))
            label = re.sub(r"Action$", "", h.name.split("::")[0])  # GetEventsAction::__invoke -> GetEvents
            collection = bool(_COLLECTION_NAME_RE.match(label) or _DROPDOWN_RE.search(label)
                              or _PUBLIC_FLOW_RE.search(label) or _PLURAL_GET_RE.match(label))
            score = (0.45 * min(consensus, 1.0) + 0.25 * (0.0 if others else 1.0)
                     + 0.20 * (1.0 if h.object_ref else 0.0) + 0.10 * (0.0 if collection else 1.0))
            if h.covered_by:
                confidence = "low"
                score *= 0.3
            elif others:
                confidence = "low"  # a different check is there; it may be equivalent
                score *= 0.6
            elif consensus >= 0.7 and h.object_ref and not collection:
                confidence = "high"
            elif consensus >= 0.5 and (h.object_ref or not collection):
                confidence = "medium"
            else:
                confidence = "low"
            files_in_group = len({m.rel for m in members})
            if confidence == "high" and not key.endswith("#file") and files_in_group > 1 and (
                    f"{h.rel}#file" in groups or total / files_in_group > 3):
                # Directory-wide consensus is strong where each file holds one
                # or two handlers (Portainer's customtemplate_*.go), weak where
                # each file is a controller with its own policy (Laravel).
                confidence = "medium"
            if confidence == "high" and h.authn and _ADMIN_GATE_RE.search(best):
                # Signed in but not admin, in a module of admin routes: usually a
                # user-facing endpoint by design (open-webui's per-user valves).
                confidence = "medium"
            if confidence == "high" and (_SELF_SCOPE_RE.search(label) or _SELF_SCOPE_RE.search(Path(h.rel).stem)):
                confidence = "medium"  # acts on the caller's own account
            if not strong and confidence != "low":
                # Only a refusal shape is shared, not a named check.
                confidence = "medium" if confidence == "high" else "low"
                score *= 0.7
            routed = route_guards(repo, h.name, h.rel) if confidence != "low" else []
            if routed:
                confidence = {"high": "medium", "medium": "low"}.get(confidence, "low")
                score *= 0.5
            examples = [f"{m.name} ({Path(m.rel).name}:{m.line})" for m in members if best in m.guards][:4]
            rationale = (
                f"{holders} of {total} handlers in `{key.removesuffix('#file')}` call `{best}`"
                + (f" (and {', '.join(f'`{d}`' for d in [d for d in dominant if d != best][:2])})"
                   if len(dominant) > 1 else "")
                + f"; `{h.name}` calls none of them"
                + ("" if not others else f", though it does call {', '.join(f'`{o}`' for o in others[:3])}")
                + (". It reads an object named in the request" if h.object_ref else "")
                + (f". Class-level guard present: `{h.covered_by}`" if h.covered_by else "")
                + (f". Its route registration wraps it in {', '.join(f'`{r}`' for r in routed[:3])}" if routed else "")
                + (". Its name suggests a collection/create/public endpoint, which often needs no per-object check"
                   if collection else "")
                + "."
            )
            lead = AuditLead(h.rel, h.name, h.line, dominant, holders, total, key.removesuffix("#file"),
                             round(score, 3), confidence, others, routed, h.object_ref, rationale, examples)
            prev = leads.get((h.rel, h.name))
            if prev is None or lead.score > prev.score:
                leads[(h.rel, h.name)] = lead
    rank = {"high": 0, "medium": 1, "low": 2}
    return sorted(leads.values(), key=lambda l: (rank[l.confidence], -l.score, l.file_path))
