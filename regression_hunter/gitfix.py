"""Reads the real fix commit(s) of an advisory from the local clone.

The advisory's prose is written by a person and often names no file and
shows no code. The fix commit always does: it is the authoritative record
of which file changed and which protective call was added. Everything this
module reports can be checked with `git show <sha>`.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .models import GuardEvidence

SOURCE_EXTENSIONS = {
    ".go", ".php", ".java", ".py", ".js", ".ts", ".rb", ".cs", ".kt",
    ".jsx", ".tsx", ".mjs", ".cjs", ".scala", ".rs",
}
TEST_MARKERS = ("_test.", ".test.", ".spec.", "test_", "/tests/", "/test/", "/__tests__/", "/spec/", "/fixtures/")

# A commit touching more files than this is usually a release merge or a
# refactor, not a focused fix; its added calls say little about the guard.
MAX_FILES_IN_FIX = 40

_CALL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*(?:(?:\.|->|::)[A-Za-z_][A-Za-z0-9_]*)*)\s*\(")
_DECORATOR_RE = re.compile(r"^\s*@([A-Za-z_][A-Za-z0-9_.]*)")
_PHP_ATTRIBUTE_RE = re.compile(r"#\[\s*([A-Za-z_][A-Za-z0-9_\\]*)")
# Identifiers that name a refusal: ErrGenericForbidden{}, AccessDeniedException,
# HTTP_403_FORBIDDEN, PermissionDenied. Adding one is how many fixes deny.
_DENY_IDENT_RE = re.compile(
    r"\b([A-Za-z_]\w*(?:Forbidden|Denied|Unauthori[sz]ed|NotAllowed|FORBIDDEN|DENIED|UNAUTHORI[SZ]ED)\w*)\b"
)
# Go type assertion used as a deny condition: `if _, is := a.(*LinkSharing); is {`
_GO_TYPE_CHECK_RE = re.compile(r"^\s*(?:if|case)\b.*?\.\(\s*\*?([A-Z]\w*)\s*\)")
# Ownership comparisons: `message.user_id != user.id`, `$doc->owner_id !== $user->id`,
# `x.UserID != u.ID`. The token names the field, e.g. `owner-check:user_id`.
# Role checks: `user.role != 'admin'`, `u.Role == "owner"`, `$user->role !== 'admin'`,
# `'admin' in user.roles`, and boolean flags `user.is_superuser`, `$user->isSuperUser`.
# Token: `role-check:admin`, `role-check:is_superuser`.
_ROLE_VALUE_RE = re.compile(
    r"(?:\.|->|\[['\"])roles?['\"]?\]?\s*(?:!==?|===?|not\s+in|in)\s*[\[(]?\s*['\"](\w+)['\"]"
    r"|['\"](\w+)['\"]\s*(?:!==?|===?|not\s+in|in)\s*\$?\w+(?:\.|->)roles?\b",
    re.I,
)
ROLE_FLAGS = ("is_admin", "is_superuser", "is_superadmin", "is_staff", "is_owner",
              "isadmin", "issuperuser", "issuperadmin", "isowner", "issuper")
_ROLE_FLAG_RE = re.compile(r"(?:\.|->)(" + "|".join(ROLE_FLAGS) + r")\b(?!\s*\()", re.I)
_CONDITION_RE = re.compile(r"^\s*(?:\}\s*)?(?:if|elif|elseif|else\s+if|unless|and|or|&&|\|\||not|!|return|assert)\b|^\s*(?:and|or|&&|\|\|)\s", re.I)
OWNER_FIELDS = r"(?:user_?id|owner_?id|author_?id|creator_?id|created_?by|owner|user)"
_OWNER_CHECK_RE = re.compile(
    rf"(?:\.|->)({OWNER_FIELDS})\s*(?:!==?|===?)\s*\$?\w+(?:\.|->)(?:id|ID|Id|get_?[Ii]d\(\))\b"
    rf"|\$?\w+(?:\.|->)(?:id|ID|Id)\s*(?:!==?|===?)\s*\$?\w+(?:\.|->)({OWNER_FIELDS})\b",
    re.I,
)

# Hunk header function context: git's own language drivers are enabled via
# a temporary attributes file so PHP/Python/Java methods (indented, which
# the default heuristic skips) are named correctly.
_GIT_DRIVERS = {
    "*.go": "golang", "*.php": "php", "*.py": "python", "*.java": "java",
    "*.kt": "kotlin", "*.cs": "csharp", "*.rb": "ruby", "*.rs": "rust",
}
_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@ ?(.*)$")
_FUNC_NAME_RES = [
    re.compile(r"\bfunc\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]"),          # Go
    re.compile(r"\b(?:function|def|fn)\s+&?([A-Za-z_]\w*)\s*\("),            # PHP, Python, JS, Rust
    re.compile(r"\b([A-Za-z_]\w*)\s*\([^()]*\)\s*(?::\s*[\w?\\|<>\[\]]+\s*)?(?:throws\s+[\w., ]+)?\s*\{?\s*$"),  # Java, C#, TS methods
    # git cuts hunk headers at 80 characters, so a long Java/C# signature
    # arrives without its closing parenthesis: `public void listRoles(Context ctx, ListRolesR`
    re.compile(r"^\s*(?:[\w@<>\[\],.?]+\s+)+([A-Za-z_]\w*)\s*\([^)]*$"),
]
_NOT_FUNC_NAMES = {"if", "for", "while", "switch", "catch", "return", "new", "else", "class", "elseif"}


def function_name(context: str) -> str | None:
    for rx in _FUNC_NAME_RES:
        m = rx.search(context)
        if m and m.group(1) not in _NOT_FUNC_NAMES:
            return m.group(1)
    return None

# Substrings that make a call name look like an access-control check.
GUARD_KEYWORDS = (
    "authoriz", "authoris", "permission", "canaccess", "hasaccess", "policy",
    "checktoken", "forbidden", "denied", "denyaccess", "acl", "ownedby",
    "isadmin", "isowner", "ismember", "isallowed", "isgranted", "isauthorized",
    "hasrole", "hasscope", "haspermission", "hasright", "requirepermission",
    "requirerole", "requireadmin", "requireauth", "resourcecontrol",
    "checkaccess", "checkpermission", "assertcan", "login_required",
    "permission_required", "preauthorize", "rolesallowed", "secured",
    "currentteam", "reqadmin", "accesscontrol", "rbac", "privilege",
    "gate", "guard", "middleware", "scope",
)
# Call names that contain a keyword but are not checks.
GUARD_STOPLIST = {"scope", "middleware", "guard", "gate"}
_CAN_PREFIX_RE = re.compile(r"^(?:can|Can|CAN)(?:[A-Z_])")
# RequireAdmin, requireLogin, EnsureAuthenticated, MustBeOwner, mustOwn...
_REQUIRE_PREFIX_RE = re.compile(r"^(?:[Rr]equire|[Ee]nsure|[Mm]ust)(?:[A-Z_])")


def last_segment(symbol: str) -> str:
    for prefix in ("deny:", "type-check:", "owner-check:", "role-check:"):
        if symbol.startswith(prefix):
            return symbol[len(prefix):]
    return re.split(r"\.|->|::|\\", symbol.lstrip("@").removeprefix("#["))[-1]


# snake_case accessors that contain a keyword but only fetch data.
_SNAKE_NOT_GUARD_RE = re.compile(r"^(?:get|list|load|fetch|set|update|create|delete|filter|build|serialize)_", re.I)
# getObjectPrivileges, listPermissions, setRole: accessors, not checks.
_CAMEL_NOT_GUARD_RE = re.compile(r"^(?:get|list|load|fetch|set|update|create|delete|filter|build|serialize|to|from)[A-Z]")
# has_folder_write_access, user_can_edit, check_chat_access, verify_owner...
_SNAKE_GUARD_RE = re.compile(
    r"^(?:has|can|user_can|check|verify|ensure|assert|require|validate)_\w*"
    r"(?:access|permission|owner|ownership|role|admin|member|write|read|edit|delete|allowed)\w*$"
)


# Gate::allows, Gate::denies, $user->can, request.user.has_perm ...
_GATE_CALL_RE = re.compile(
    r"^(?:Gate::|\$?\w*user\w*(?:->|\.))(?:allows|denies|check|inspect|any|none|can|cannot|cant|has_perm|has_perms)$",
    re.I,
)


# IsSystemAdmin, UserIsProjectMember, hasWorkspaceOwner; CheckProjectAccess,
# verifyProjectPermission; respondAdminRequired.
_CAMEL_ROLE_GUARD_RE = re.compile(
    r"^(?:[Ii]s|[Uu]serIs|[Hh]as|[Uu]serHas)[A-Z]\w*(?:Admin|Owner|Member|Manager|Superuser|SuperUser|Moderator|Staff)$"
    r"|^(?:[Cc]heck|[Vv]erify|[Aa]ssert|[Ee]nforce)[A-Z]\w*(?:Access|Permission|Permissions|Owner|Ownership|Role|Admin)$"
    r"|(?:Admin|Permission|Role|Owner)Required$"
)


def looks_like_guard(symbol: str) -> bool:
    if symbol.startswith(("deny:", "type-check:", "owner-check:", "role-check:")):
        return True  # only ever produced from refusal-shaped code
    if _GATE_CALL_RE.match(symbol):
        return True
    name = last_segment(symbol)
    # snake_case names (has_folder_write_access, is_admin) match the same
    # vocabulary as camelCase ones once the underscores are gone.
    lowered = name.lower().replace("_", "")
    if lowered in GUARD_STOPLIST or _SNAKE_NOT_GUARD_RE.match(name) or _CAMEL_NOT_GUARD_RE.match(name):
        return False
    if (_CAN_PREFIX_RE.match(name) or _REQUIRE_PREFIX_RE.match(name) or _SNAKE_GUARD_RE.match(name)
            or _CAMEL_ROLE_GUARD_RE.search(name)):
        return True
    # Short keywords (acl, rbac) must be a whole word of the name, or
    # `_metadata_clause` ("metad-acl-ause") reads as an ACL check.
    words = {w.lower() for w in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", name)}
    return any((kw in words) if len(kw) <= 4 else (kw.replace("_", "") in lowered) for kw in GUARD_KEYWORDS)


def symbol_present(text: str, symbol: str) -> bool:
    """Whether `text` uses `symbol`, compared by its final name so that
    `authorization.UserCanAccessResource(` and a differently-qualified call
    to the same function both count."""
    if symbol.startswith("deny:"):
        return re.search(rf"\b{re.escape(symbol[5:])}\b", text) is not None
    if symbol.startswith("type-check:"):
        return re.search(rf"\.\(\s*\*?{re.escape(symbol[11:])}\s*\)", text) is not None
    if symbol.startswith("role-check:"):
        value = symbol[11:]
        if value.lower() in ROLE_FLAGS:
            return re.search(rf"(?:\.|->){re.escape(value)}\b", text, re.I) is not None
        v = re.escape(value)
        # An equivalent role gate under its own name: FastAPI
        # Depends(get_admin_user), RequireAdmin(), @admin_required, isAdmin().
        if re.search(rf"\b(?:get|require|ensure|check|verify|is|has|must_be|only)_?{v}\w*\s*[(),\]]"
                     rf"|\b{v}_?(?:required|only|guard|middleware)\b", text, re.I):
            return True
        return re.search(rf"roles?['\"]?\]?\s*(?:!==?|===?|not\s+in|in)\s*[\[(]?\s*['\"]{v}['\"]"
                         rf"|['\"]{v}['\"]\s*(?:!==?|===?|not\s+in|in)\s*\$?\w+(?:\.|->)roles?\b",
                         text, re.I) is not None
    if symbol.startswith("owner-check:"):
        field = re.escape(symbol[12:])
        return re.search(rf"(?:\.|->|\[['\"]){field}\b['\"]?\]?\s*(?:!==?|===?)"
                         rf"|(?:!==?|===?)\s*\$?\w+(?:\.|->){field}\b", text, re.I) is not None
    name = re.escape(last_segment(symbol))
    if symbol.startswith("@"):
        return re.search(rf"@[\w.]*\b{name}\b", text) is not None
    if symbol.startswith("#["):
        return re.search(rf"#\[\s*[\w\\]*\b{name}\b", text) is not None
    return re.search(rf"\b{name}\s*\(", text) is not None


def is_source_file(path: str) -> bool:
    return Path(path).suffix.lower() in SOURCE_EXTENSIONS


def is_test_path(path: str) -> bool:
    lowered = "/" + path.replace("\\", "/").lower()
    return any(marker in lowered for marker in TEST_MARKERS)


def extract_symbols(line: str) -> list[str]:
    symbols = [m.group(1) for m in _CALL_RE.finditer(line)]
    deco = _DECORATOR_RE.match(line)
    if deco:
        symbols.append("@" + deco.group(1))
    for attr in _PHP_ATTRIBUTE_RE.finditer(line):
        symbols.append("#[" + attr.group(1))
    return symbols


_DEFINITION_RE = re.compile(r"\b(?:def|func|function|fn|sub)\s+(?:\([^)]*\)\s*)?(\w+)\s*\(")


def extract_guard_tokens(line: str) -> list[str]:
    """Calls and decorators, plus refusal identifiers and Go type-assertion
    conditions. Comments are skipped: a fix explaining a check in prose is
    not the check."""
    stripped = line.strip()
    if stripped.startswith(("//", "#", "*", "/*")) and not stripped.startswith("#["):
        return []
    defined = set(_DEFINITION_RE.findall(line))
    tokens = [t for t in extract_symbols(line) if last_segment(t) not in defined]
    tokens += [f"deny:{m.group(1)}" for m in _DENY_IDENT_RE.finditer(line)]
    tc = _GO_TYPE_CHECK_RE.match(line)
    if tc:
        tokens.append(f"type-check:{tc.group(1)}")
    for m in _OWNER_CHECK_RE.finditer(line):
        tokens.append(f"owner-check:{(m.group(1) or m.group(2)).lower()}")
    # Role checks count only in a condition: `user.role = 'admin'` in a
    # seeder or `role: 'admin'` in a fixture is data, not a check.
    if _CONDITION_RE.search(line) or re.search(r"\bif\b|\?\s*[^:]+:", line):
        for m in _ROLE_VALUE_RE.finditer(line):
            tokens.append(f"role-check:{(m.group(1) or m.group(2)).lower()}")
        for m in _ROLE_FLAG_RE.finditer(line):
            tokens.append(f"role-check:{m.group(1).lower()}")
    # One construct, one token: `#[IsGranted(...)]` is not also a call to
    # IsGranted, and `createAccessDeniedException()` is not also a deny name.
    # Prefer the most specific form: attribute/decorator, then call, then deny.
    priority = lambda t: 0 if t.startswith(("#[", "@")) else 2 if t.startswith(("deny:", "type-check:", "owner-check:", "role-check:")) else 1
    chosen: dict[str, str] = {}
    for t in sorted(tokens, key=priority):
        chosen.setdefault(last_segment(t), t)
    return [t for t in tokens if chosen.get(last_segment(t)) == t]


def _git(repo: Path, *args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )


def is_shallow(repo: Path) -> bool:
    return _git(repo, "rev-parse", "--is-shallow-repository").stdout.strip() == "true"


def resolve_commit(repo: Path, sha: str, allow_fetch: bool = True) -> str | None:
    """Full SHA of `sha` if the commit and its parent are available locally,
    fetching just that commit from origin when the clone lacks it."""
    def local() -> str | None:
        res = _git(repo, "rev-parse", "--verify", "--quiet", f"{sha}^{{commit}}")
        if res.returncode != 0:
            return None
        full = res.stdout.strip()
        parent = _git(repo, "rev-parse", "--verify", "--quiet", f"{full}^")
        return full if parent.returncode == 0 else None

    found = local()
    if found or not allow_fetch or len(sha) != 40:
        return found
    _git(repo, "fetch", "--quiet", "--depth=2", "--no-tags", "origin", sha, timeout=300)
    return local()


def find_commits_by_id(repo: Path, ids: list[str]) -> list[str]:
    """Commits whose message mentions the GHSA/CVE id. Needs real history."""
    ids = [i for i in ids if i]
    if not ids or is_shallow(repo):
        return []
    args = ["log", "--all", "--format=%H", "-i", "--max-count=5"]
    for ident in ids:
        args += ["--grep", re.escape(ident)]
    res = _git(repo, *args)
    return [line.strip() for line in res.stdout.splitlines() if line.strip()]


SECURITY_MESSAGE_RE = re.compile(
    r"secur|vuln|auth|permission|access|privilege|ghsa|cve|forbid|bypass|leak|expos|idor|acl|rbac",
    re.IGNORECASE,
)


def _resolve_tag(repo: Path, version: str) -> str | None:
    for name in (version, f"v{version}", f"release-{version}", f"{repo.name}-{version}", f"{version}.0"):
        res = _git(repo, "rev-parse", "--verify", "--quiet", f"refs/tags/{name}^{{commit}}")
        if res.returncode == 0:
            return name
    # Product-prefixed tags (yamcs-5.13.2, server/v1.2.3): exact version after a separator.
    listed = _git(repo, "tag", "-l", f"*{version}").stdout.split()
    exact = [t for t in listed if re.search(rf"(?:^|[-_/v]){re.escape(version)}$", t)]
    return min(exact, key=len) if exact else None


def find_commits_by_version(
    repo: Path, versions: list[str], hint_files: list[str], max_commits: int = 60,
) -> list[str]:
    """Candidate fix commits between the release that fixed the advisory and
    the release before it.

    Patch releases are small, so this range usually holds the fix. When the
    advisory names a file, only commits touching it are returned; otherwise
    only commits whose message reads like a security change. The caller
    keeps only commits that actually add a guard."""
    if is_shallow(repo):
        return []
    for version in versions:
        tag = _resolve_tag(repo, version)
        if not tag:
            continue
        prev = _git(repo, "describe", "--tags", "--abbrev=0", f"{tag}^").stdout.strip()
        if not prev:
            continue
        rng = f"{prev}..{tag}"
        if hint_files:
            res = _git(repo, "log", "--no-merges", "--format=%H", rng, "--", *hint_files)
            shas = [s for s in res.stdout.split() if s]
            if shas:
                return shas[:max_commits]
        res = _git(repo, "log", "--no-merges", "--format=%H%x09%s", rng)
        rows = [line.split("\t", 1) for line in res.stdout.splitlines() if "\t" in line]
        if not rows or len(rows) > max_commits * 3:
            continue  # a huge range is a major release; too noisy to mine
        # Without a file to anchor on, only commits that say they are about
        # security are trusted; mining every commit in a release would turn
        # unrelated refactors into "guards".
        security = [sha for sha, subject in rows if SECURITY_MESSAGE_RE.search(subject)]
        if security:
            return security[:max_commits]
    return []


@dataclass
class FileChange:
    path: str
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    # Name of the function each added line sits in, when git can tell.
    added_funcs: list[str | None] = field(default_factory=list)


def _attributes_file() -> Path:
    import tempfile
    path = Path(tempfile.gettempdir()) / "regression-hunter.gitattributes"
    content = "".join(f"{glob} diff={driver}\n" for glob, driver in _GIT_DRIVERS.items())
    try:
        if not path.exists() or path.read_text() != content:
            path.write_text(content)
    except OSError:
        pass
    return path


def commit_changes(repo: Path, sha: str) -> list[FileChange]:
    res = subprocess.run(
        ["git", "-c", f"core.attributesFile={_attributes_file().as_posix()}", "-C", str(repo),
         "show", "--no-color", "--unified=0", "--format=", "--no-renames", "-m", "--first-parent", sha],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
    )
    changes: list[FileChange] = []
    current: FileChange | None = None
    func: str | None = None
    for line in res.stdout.splitlines():
        if line.startswith("diff --git "):
            current = None
        elif line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current = None
                continue
            current = FileChange(path=target[2:] if target.startswith("b/") else target)
            changes.append(current)
        elif line.startswith("--- "):
            continue
        elif line.startswith("@@"):
            m = _HUNK_RE.match(line)
            func = function_name(m.group(1)) if m else None
        elif current is not None and line.startswith("+"):
            current.added.append(line[1:])
            # A function defined on this very line names the lines after it.
            defined = function_name(line[1:])
            if defined and re.match(r"\s*(?:func|function|def|public|private|protected|static|async|fn)\b", line[1:]):
                func = defined
            current.added_funcs.append(func)
        elif current is not None and line.startswith("-"):
            current.removed.append(line[1:])
    return changes


@dataclass
class FixMining:
    commits: list[str]
    origin_files: list[str]
    guards: list[GuardEvidence]
    touched_source_files: list[str]


def mine_fix(repo: Path, shas: list[str], allow_fetch: bool = True,
             focus_files: list[str] | None = None) -> FixMining:
    """Guards the fix commits added, and the non-test files they went into.

    A commit larger than MAX_FILES_IN_FIX (typically a release that bundles
    several fixes, as Kimai does) is mined only in `focus_files`, the files
    the advisory itself names; without such names it is skipped."""
    used: list[str] = []
    guards: list[GuardEvidence] = []
    touched: list[str] = []
    focus = {f.lstrip("/") for f in (focus_files or [])}
    for sha in shas:
        full = resolve_commit(repo, sha, allow_fetch=allow_fetch)
        if not full:
            continue
        changes = [c for c in commit_changes(repo, full) if is_source_file(c.path)]
        if len(changes) > MAX_FILES_IN_FIX:
            changes = [c for c in changes if c.path in focus]
        if not changes:
            continue
        used.append(full)
        for change in changes:
            if is_test_path(change.path):
                continue
            if change.path not in touched:
                touched.append(change.path)
            before = {last_segment(s) for line in change.removed for s in extract_guard_tokens(line)}
            stem = Path(change.path).stem
            for line, func in zip(change.added, change.added_funcs):
                for sym in extract_guard_tokens(line):
                    if not looks_like_guard(sym) or last_segment(sym) in before or last_segment(sym) == stem:
                        continue
                    if any(g.symbol == sym and g.file_path == change.path and g.function == func for g in guards):
                        continue
                    guards.append(GuardEvidence(sym, change.path, line.strip()[:200], full, func))
    # A check the fix defines and also calls elsewhere (Yamcs: Context's
    # checkAnyObjectPrivilege, called from IndexesApi) is infrastructure:
    # lines added inside it implement the check rather than use it, and its
    # file's peers are not handlers. Its call sites are kept.
    called = {last_segment(g.symbol) for g in guards}
    guards = [g for g in guards if not (g.function and g.function in called)]
    origin_files: list[str] = []
    for g in guards:
        if g.file_path not in origin_files:
            origin_files.append(g.file_path)
    return FixMining(used, origin_files, guards, touched)
