"""Fix-commit mining and peer consensus, against a REAL local git repo.

The fixture reproduces the shape of the Portainer case in miniature: a
directory of handlers, most of which already check access; a fix commit
adds the check to one handler (`item_file.go`); its twin `item_fetch.go`
reads the same record and still lacks it; `item_list.go` is a collection
endpoint that never needed a per-record check.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from regression_hunter import cache
from regression_hunter.consensus import assess_peers, handler_shape
from regression_hunter.export import to_json, to_sarif
from regression_hunter.extract import build_signature_from_repo
from regression_hunter.gitfix import (
    find_commits_by_version, looks_like_guard, mine_fix, symbol_present,
)
from regression_hunter.models import Advisory
from regression_hunter.osv import commits_for_repo, fixed_versions
from regression_hunter.siblings import find_candidates

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git required")

READ_RECORD = """
    id := request.RouteID(r)
    item, err := h.Store.Item().Read(id)
    if err != nil {
        return httperror.NotFound(err)
    }
    content := h.Files.GetContent(item.Path)
"""
GUARD = """
    if !authorization.UserCanAccessResource(ctx.UserID, item.Access) {
        return httperror.Forbidden("denied")
    }
"""


def handler(name: str, body: str) -> str:
    return f"package items\n\nfunc (h *Handler) {name}(w Writer, r *Request) error {{{body}\n    return nil\n}}\n"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path):
    root = tmp_path / "proj"
    d = root / "api" / "items"
    d.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "commit.gpgsign", "false")

    (d / "item_inspect.go").write_text(handler("inspect", READ_RECORD + GUARD))
    (d / "item_update.go").write_text(handler("update", READ_RECORD + GUARD + "    h.Store.Item().Update(id, item)\n"))
    (d / "item_delete.go").write_text(handler("delete", READ_RECORD + GUARD + "    h.Store.Item().Delete(id)\n"))
    (d / "item_file.go").write_text(handler("file", READ_RECORD))
    (d / "item_fetch.go").write_text(handler("fetch", READ_RECORD + "    h.Git.Pull(item.Repo)\n"))
    (d / "item_list.go").write_text(handler("list", "\n    items := h.Store.Item().All()\n    filtered := FilterVisible(items, ctx)\n"))
    (d / "handler.go").write_text("package items\n\nfunc NewHandler() *Handler { return &Handler{} }\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "initial")
    _git(root, "tag", "1.0.0")

    (d / "item_file.go").write_text(handler("file", READ_RECORD + GUARD))
    (root / "api" / "items" / "item_file_test.go").write_text("package items\n// test\n")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "fix: check access on item file endpoint")
    fix_sha = _git(root, "rev-parse", "HEAD")
    _git(root, "tag", "1.0.1")
    return root, fix_sha


def test_mine_fix_reads_guards_from_the_real_diff(repo):
    root, sha = repo
    mined = mine_fix(root, [sha], allow_fetch=False)
    assert mined.commits == [sha]
    assert mined.origin_files == ["api/items/item_file.go"]
    symbols = {g.symbol for g in mined.guards}
    assert "authorization.UserCanAccessResource" in symbols
    assert "httperror.Forbidden" in symbols
    # The pre-existing NotFound call and the test file are not evidence.
    assert "httperror.NotFound" not in symbols
    assert all(not g.file_path.endswith("_test.go") for g in mined.guards)


def test_consensus_ranks_the_twin_high_and_the_list_endpoint_lower(repo):
    root, sha = repo
    mined = mine_fix(root, [sha], allow_fetch=False)
    verdicts = {v.path.name: v for v in assess_peers(root / "api/items/item_file.go",
                                                     [g.symbol for g in mined.guards])}
    assert set(verdicts) == {"item_fetch.go", "item_list.go"}  # guarded peers are not flagged
    assert verdicts["item_fetch.go"].confidence == "high"
    assert verdicts["item_list.go"].confidence != "high"
    assert verdicts["item_fetch.go"].score > verdicts["item_list.go"].score
    assert verdicts["item_fetch.go"].peers_with_guard == 4  # inspect, update, delete + the fixed file


def test_version_range_locates_the_fix_without_a_commit_url(repo):
    root, sha = repo
    assert find_commits_by_version(root, ["1.0.1"], ["api/items/item_file.go"]) == [sha]
    # No file hint: only commits whose message reads like a security change.
    assert find_commits_by_version(root, ["1.0.1"], []) == [sha]
    assert find_commits_by_version(root, ["9.9.9"], []) == []


def test_end_to_end_signature_and_candidates(repo):
    root, sha = repo
    adv = Advisory("GHSA-test-test-test", None, "Missing access check on item file endpoint", "", "medium",
                   fix_commits=[sha])
    sig = build_signature_from_repo(adv, root, allow_fetch=False)
    assert sig.source == "diff"
    cands = find_candidates(sig, root)
    assert cands[0].file_path == "api/items/item_fetch.go"
    assert cands[0].confidence == "high"
    assert all(c.file_path != "api/items/item_file.go" or c.function for c in cands)

    sarif = json.loads(to_sarif([(sig, cands)], "o/r"))
    assert sarif["version"] == "2.1.0"
    result = sarif["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "api/items/item_fetch.go"
    assert json.loads(to_json([(sig, cands)], "o/r"))["advisories"][0]["signature_source"] == "diff"


@pytest.mark.parametrize("symbol,expected", [
    ("authorization.UserCanAccessResource", True),
    ("$this->authorize", True),
    ("Gate::denies", True),
    ("gate", False),
    ("CanWrite", True),
    ("canEdit", True),
    ("Candidate", False),
    ("@login_required", True),
    ("strings.HasPrefix", False),
    ("isset", False),
    ("middleware", False),
])
def test_guard_vocabulary(symbol, expected):
    assert looks_like_guard(symbol) is expected


def test_symbol_present_matches_by_final_name_only_as_a_call():
    text = "ok := auth.UserCanAccessResource(id)\nvar UserCanAccessResourceDocs = 1\n"
    assert symbol_present(text, "authorization.UserCanAccessResource")
    assert not symbol_present("var UserCanAccessResourceX = 1", "authorization.UserCanAccessResource")
    assert symbol_present("@login_required\ndef view(): pass", "@login_required")


def test_handler_shape_recognises_common_frameworks():
    assert "recv:Handler" in handler_shape("func (h *Handler) x() {}")
    assert "extends:AbstractController" in handler_shape("class A extends AbstractController {")
    assert "pybase:APIView" in handler_shape("class A(views.APIView):\n    pass")
    assert "router-calls" in handler_shape("router.get('/x', fn)")


def test_osv_reference_parsing_keeps_only_this_repository():
    urls = [
        "https://github.com/Owner/Repo/commit/ABCDEF1234567890abcdef1234567890abcdef12",
        "https://github.com/fork/Repo/commit/1111111111111111111111111111111111111111",
    ]
    assert commits_for_repo(urls, "owner", "repo") == ["abcdef1234567890abcdef1234567890abcdef12"]
    data = {"affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.1"}]}]}]}
    assert fixed_versions(data) == ["2.0.1"]


def test_cache_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("REGRESSION_HUNTER_CACHE", str(tmp_path))
    assert cache.load("ns", "a/b") is None
    cache.store("ns", "a/b", {"x": 1})
    assert cache.load("ns", "a/b") == {"x": 1}
    assert cache.load("ns", "a/b", ttl=-1) is None  # expired
    assert cache.load("ns", "a/b", ttl=None) == {"x": 1}  # offline accepts any age


def perm(owner: str, extra: str = "") -> str:
    return (
        f"package models\n\nfunc (x *{owner}) CanUpdate(a Auth) (bool, error) {{\n{extra}"
        f"    return x.OwnerID == a.GetID(), nil\n}}\n\n"
        f"func (x *{owner}) CanRead(a Auth) (bool, error) {{\n    return true, nil\n}}\n"
    )


LINK_SHARE_CHECK = "    if _, is := a.(*LinkSharing); is {\n        return false, ErrGenericForbidden{}\n    }\n"


def test_function_level_finds_same_named_function_missing_the_deny_branch(tmp_path):
    root = tmp_path / "proj"
    d = root / "pkg" / "models"
    d.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "commit.gpgsign", "false")
    for owner in ("Team", "Project", "Label", "Bot"):
        (d / f"{owner.lower()}_permissions.go").write_text(perm(owner))
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "initial")
    # The fix rejects link shares in three CanUpdate methods and forgets Bot.
    for owner in ("Team", "Project", "Label"):
        (d / f"{owner.lower()}_permissions.go").write_text(perm(owner, LINK_SHARE_CHECK))
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "fix: link shares must not update")
    sha = _git(root, "rev-parse", "HEAD")

    mined = mine_fix(root, [sha], allow_fetch=False)
    assert {g.function for g in mined.guards} == {"CanUpdate"}
    assert "type-check:LinkSharing" in {g.symbol for g in mined.guards}
    assert "deny:ErrGenericForbidden" in {g.symbol for g in mined.guards}
    # one construct is one token: no duplicate call + deny entries
    from regression_hunter.gitfix import extract_guard_tokens
    assert extract_guard_tokens("#[IsGranted('edit', 'x')]") == ["#[IsGranted"]
    assert extract_guard_tokens("throw $this->createAccessDeniedException();") == ["this->createAccessDeniedException"]

    adv = Advisory("GHSA-func-test-0000", None, "Link shares can update", "", "high", fix_commits=[sha])
    sig = build_signature_from_repo(adv, root, allow_fetch=False)
    cands = find_candidates(sig, root)
    assert cands[0].file_path == "pkg/models/bot_permissions.go"
    assert cands[0].function == "Bot.CanUpdate"
    assert cands[0].confidence == "high"
    # CanRead was never touched by the fix and must not be reported.
    assert all(c.function != "Bot.CanRead" for c in cands)


@pytest.mark.parametrize("src,expected", [
    ("<?php\n#[Route(path: '/admin/user')]\n#[IsGranted('view_user')]\nfinal class UserController {}\n", "#[IsGranted('view_user')]"),
    ("<?php\n/**\n * @IsGranted(\"ROLE_ADMIN\")\n */\nclass A {}\n", "* @IsGranted(\"ROLE_ADMIN\")"),
    ("@PreAuthorize(\"hasRole('ADMIN')\")\n@RestController\npublic class C {}\n", "@PreAuthorize(\"hasRole('ADMIN')\")"),
    ("[Authorize(Roles = \"Admin\")]\npublic class C : Controller {}\n", "[Authorize(Roles = \"Admin\")]"),
    ("class V(LoginRequiredMixin, View):\n    pass\n", "LoginRequiredMixin"),
    ("class V(APIView):\n    permission_classes = [IsAdminUser]\n", "permission_classes = ["),
    ("class V(APIView):\n    permission_classes = [AllowAny]\n", None),
    ("<?php\n#[Route(path: '/x')]\nclass Open {}\n", None),
    ("<?php\nuse Foo;\n#[IsGranted('x')]\nfunction f() {}\nclass Later {}\n", None),
])
def test_class_level_guard(src, expected):
    from regression_hunter.consensus import class_level_guard
    assert class_level_guard(src) == expected


@pytest.mark.parametrize("line,token", [
    ("if target_message.user_id != user.id:", "owner-check:user_id"),
    ("if ($doc->owner_id !== $user->id) {", "owner-check:owner_id"),
    ("if item.UserID != u.ID {", "owner-check:userid"),
    ("if user.id != chat.user_id:", "owner-check:user_id"),
])
def test_ownership_comparison_is_a_guard(line, token):
    from regression_hunter.gitfix import extract_guard_tokens, symbol_present
    assert token in extract_guard_tokens(line)
    assert symbol_present("    if x.user_id != user.id:\n" if "user_id" in token else line, token)


@pytest.mark.parametrize("name,expected", [
    ("has_folder_write_access", True), ("user_can_edit", True), ("check_chat_access", True),
    ("is_admin", True), ("verify_owner", True),
    ("get_permissions", False), ("list_access_grants", False), ("update_user_role", False),
])
def test_snake_case_guard_names(name, expected):
    from regression_hunter.gitfix import looks_like_guard
    assert looks_like_guard(name) is expected


@pytest.mark.parametrize("src,expected", [
    ('g.POST("public_key", GetPublicKey)', False),
    ('r.POST("templates/quick_config/analyze", AnalyzeQuickConfig)\nr.GET("x", List)', False),
    ('r.DELETE("notifications/:id", Destroy)', True),
    ('r.GET("analytic", Analytic)', False),
    ("Route::post('labels', [LabelsController::class, 'store']);", True),
])
def test_route_table_mutation_detection(src, expected):
    from regression_hunter.consensus import registers_mutation
    assert registers_mutation(src) is expected


@pytest.mark.parametrize("line,token", [
    ("        if user.role != 'admin':", "role-check:admin"),
    ('    if u.Role == "owner" {', "role-check:owner"),
    ("        if ($user->role !== 'admin') {", "role-check:admin"),
    ("    if 'admin' not in user.roles:", "role-check:admin"),
    ("    if not request.user.is_superuser:", "role-check:is_superuser"),
    ("            and user.role == 'admin'", "role-check:admin"),
])
def test_role_check_is_a_guard(line, token):
    from regression_hunter.gitfix import extract_guard_tokens, symbol_present
    assert token in extract_guard_tokens(line)
    assert symbol_present(line, token)
    assert not symbol_present("x = 1\n", token)


@pytest.mark.parametrize("line", [
    "    user.role = 'admin'",
    "    {'role': 'admin', 'name': 'x'}",
    "    $user->isSuperUser()",  # a call: already a guard token by name, not a flag
])
def test_role_assignment_is_not_a_check(line):
    from regression_hunter.gitfix import extract_guard_tokens
    assert not [t for t in extract_guard_tokens(line) if t.startswith("role-check:")]


@pytest.mark.parametrize("text", [
    "async def f(user=Depends(get_admin_user)):\n",
    "r.Use(middleware.RequireAdmin())\n",
    "@admin_required\ndef f(): pass\n",
    "if (!$user->isAdmin()) abort(403);\n",
])
def test_equivalent_role_gates_count_as_the_role_check(text):
    from regression_hunter.gitfix import symbol_present
    assert symbol_present(text, "role-check:admin")


def test_unrelated_admin_words_are_not_a_role_gate():
    from regression_hunter.gitfix import symbol_present
    assert not symbol_present("url = admin_url('x')\nlog('admin')\n", "role-check:admin")


JAVA_API = """package org.example.api;

public class RolesApi extends AbstractRolesApi<Context> {

    @Override
    public void listRoles(Context ctx, ListRolesRequest request, Observer<ListRolesResponse> observer) {
{list_check}        observer.complete(ListRolesResponse.newBuilder().build());
    }

    @Override
    public void getRole(Context ctx, GetRoleRequest request, Observer<RoleInfo> observer) {
{get_check}        observer.complete(RoleInfo.newBuilder().build());
    }

    @Override
    public void subscribeRoles(Context ctx, SubscribeRolesRequest request, Observer<RoleInfo> observer) {
        observer.next(RoleInfo.newBuilder().build());
    }

    @Override
    public void getOwnUser(Context ctx, Empty request, Observer<UserInfo> observer) {
        observer.complete(toUserInfo(ctx.user));
    }

    @Override
    public void deleteUser(Context ctx, DeleteUserRequest request, Observer<Empty> observer) {
        ctx.checkSystemPrivilege(SystemPrivilege.ControlAccess);
        observer.complete(Empty.getDefaultInstance());
    }

    private static RoleInfo toRoleInfo(Role role) {
        return RoleInfo.newBuilder().build();
    }
}
"""
CHECK = "        ctx.checkSystemPrivilege(SystemPrivilege.ControlAccess);\n"


def test_sibling_method_in_fixed_file_is_found(tmp_path):
    root = tmp_path / "proj"
    d = root / "core" / "src" / "main" / "java" / "org" / "example" / "api"
    d.mkdir(parents=True)
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "t@example.invalid")
    _git(root, "config", "user.name", "Test")
    _git(root, "config", "commit.gpgsign", "false")
    f = d / "RolesApi.java"
    f.write_text(JAVA_API.replace("{list_check}", "").replace("{get_check}", ""))
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "initial")
    f.write_text(JAVA_API.replace("{list_check}", CHECK).replace("{get_check}", CHECK))
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "Add privilege checks on role requests")
    sha = _git(root, "rev-parse", "HEAD")

    adv = Advisory("GHSA-meth-test-0000", None, "Role enumeration", "", "medium", fix_commits=[sha])
    sig = build_signature_from_repo(adv, root, allow_fetch=False)
    assert sig.source == "diff"
    cands = find_candidates(sig, root)
    by_method = {c.function: c for c in cands if c.function}
    assert by_method["subscribeRoles"].confidence == "high"      # same resource, unguarded
    assert by_method["getOwnUser"].confidence != "high"          # different resource
    assert "deleteUser" not in by_method                         # already has the check
    assert "toRoleInfo" not in by_method                         # not a handler (no Context param)
    assert "listRoles" not in by_method and "getRole" not in by_method  # fixed by the commit


def test_function_name_from_truncated_hunk_header():
    from regression_hunter.gitfix import function_name
    assert function_name("public void listRoles(Context ctx, ListRolesRequest request, Observer<ListRolesR") == "listRoles"
    assert function_name("public class RolesApi extends AbstractRolesApi<Context> {") is None


def test_bare_package_private_helper_is_followed(tmp_path):
    from regression_hunter.consensus import _with_local_helpers, function_bodies
    src = """public class TcoApi {
    @Override
    public void getConfig(Context ctx, GetReq request, Observer<Conf> observer) {
        Service tco = verifyService(ctx, request.getName());
        observer.complete(tco.getConfig());
    }

    Service verifyService(Context ctx, String name) throws HttpException {
        ctx.checkSystemPrivilege(SystemPrivilege.ControlTimeCorrelation);
        return lookup(name);
    }
}
"""
    body = function_bodies(src, "getConfig", ".java")[0][1]
    assert "checkSystemPrivilege" in _with_local_helpers(src, body, ".java")
