"""Audit mode: no advisory, the directory's majority is the reference.

Each fixture is a tiny project in a real git repo (audit reads `git
ls-files` and `git grep`), shaped like the real cases it was calibrated on.
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from regression_hunter.__main__ import main
from regression_hunter.audit import audit, collect_handlers, is_weak

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git required")


def _repo(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    return tmp_path


GO_GUARDED = '''package items

func (h *Handler) item{name}(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {{
	id, _ := request.RetrieveNumericRouteVariableValue(r, "id")
	item, _ := h.DataStore.Item().Read(id)
	if !authorization.UserCanAccessResource(ctx.UserID, item.ResourceControl) {{
		return httperror.Forbidden("denied", errors.ErrResourceAccessDenied)
	}}
	return response.JSON(w, item)
}}
'''

GO_UNGUARDED = '''package items

func (h *Handler) itemGitFetch(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	id, _ := request.RetrieveNumericRouteVariableValue(r, "id")
	item, _ := h.DataStore.Item().Read(id)
	return response.JSON(w, h.fetch(item))
}

// A helper that takes the request but is only ever called, never routed.
func (h *Handler) respondFromCache(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	return response.JSON(w, nil)
}
'''

GO_ROUTER = '''package items

func NewHandler() *Handler {
	h.Handle("/items/{id}", bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.itemInspect)))
	h.Handle("/items/{id}/file", bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.itemFile)))
	h.Handle("/items/{id}", bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.itemUpdate)))
	h.Handle("/items/{id}", bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.itemDelete)))
	h.Handle("/items/{id}/git", bouncer.AuthenticatedAccess(httperror.LoggerHandler(h.itemGitFetch)))
	adminRouter := h.NewRoute().Subrouter()
	adminRouter.Use(bouncer.AdminAccess)
	adminRouter.Handle("/items/{id}/export", httperror.LoggerHandler(h.itemExport))
	h.itemStatus(w, r)
	h.respondFromCache(w, r)
}
'''


def _go_project(tmp_path: Path, extra: dict[str, str] | None = None) -> Path:
    files = {f"api/items/item_{n.lower()}.go": GO_GUARDED.format(name=n)
             for n in ("Inspect", "File", "Update", "Delete")}
    files["api/items/item_git_fetch.go"] = GO_UNGUARDED
    files["api/items/handler.go"] = GO_ROUTER
    files.update(extra or {})
    return _repo(tmp_path, files)


def test_go_twin_without_directory_check_is_high(tmp_path):
    leads = audit(_go_project(tmp_path))
    high = [l for l in leads if l.confidence == "high"]
    assert [(l.file_path, l.function) for l in high] == [("api/items/item_git_fetch.go", "itemGitFetch")]
    lead = high[0]
    assert lead.holders == 4  # the four guarded twins
    assert lead.object_ref
    assert "UserCanAccessResource" in lead.missing


def test_go_helper_that_is_only_called_is_not_a_lead(tmp_path):
    leads = audit(_go_project(tmp_path))
    assert "respondFromCache" not in {l.function for l in leads if l.confidence != "low"}


def test_go_request_parsers_are_not_handlers(tmp_path):
    repo = _go_project(tmp_path, {"api/items/payload.go": (
        "package items\n\nfunc (p *payload) Validate(r *http.Request) error {\n\treturn nil\n}\n\n"
        "func parseID(r *http.Request) (int, *httperror.HandlerError) {\n\treturn 0, nil\n}\n")})
    names = {h.name for h in collect_handlers(repo)}
    assert "Validate" not in names and "parseID" not in names
    assert "itemGitFetch" in names


def test_go_admin_subrouter_middleware_downgrades(tmp_path):
    export = '''package items

func (h *Handler) itemExport(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	id, _ := request.RetrieveNumericRouteVariableValue(r, "id")
	return response.JSON(w, h.export(id))
}
'''
    leads = audit(_go_project(tmp_path, {"api/items/item_export.go": export}))
    lead = next(l for l in leads if l.function == "itemExport")
    assert lead.confidence != "high"
    assert "bouncer.AdminAccess" in lead.route_guards


def test_authentication_only_wrapper_does_not_count(tmp_path):
    lead = next(l for l in audit(_go_project(tmp_path)) if l.function == "itemGitFetch")
    assert lead.route_guards == []  # AuthenticatedAccess says who, not what


def test_fixed_project_has_no_high(tmp_path):
    fixed = GO_GUARDED.format(name="GitFetch")
    leads = audit(_go_project(tmp_path, {"api/items/item_git_fetch.go": fixed}))
    assert not [l for l in leads if l.confidence == "high"]


def test_small_directory_has_no_convention(tmp_path):
    files = {f"api/items/item_{n.lower()}.go": GO_GUARDED.format(name=n) for n in ("Inspect", "File")}
    files["api/items/item_git_fetch.go"] = GO_UNGUARDED
    assert audit(_repo(tmp_path, files)) == []


def test_refusal_shape_alone_is_weak():
    assert is_weak("Forbidden") and is_weak("deny:ErrUnauthorized") and is_weak("httperror.Forbidden")
    assert not is_weak("UserCanAccessResource") and not is_weak("role-check:admin")


def test_error_classifiers_are_not_checks(tmp_path):
    body = '''package k

func (h *Handler) get{n}(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {{
	name := mux.Vars(r)["name"]
	_, err := cli.Get(name)
	if k8serrors.IsForbidden(err) {{
		return nil
	}}
	return nil
}}
'''
    files = {f"api/k/{n.lower()}.go": body.format(n=n) for n in ("A", "B", "C", "D")}
    files["api/k/e.go"] = "package k\n\nfunc (h *Handler) getE(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {\n\treturn nil\n}\n"
    assert audit(_repo(tmp_path, files)) == []


PY_ROUTER = '''from fastapi import APIRouter, Depends

router = APIRouter()


@router.get("/notes/{id}")
async def get_note(id: str, user=Depends(get_verified_user)):
    note = Notes.get_by_id(id)
    if note.user_id != user.id and not has_access(user.id, "read", note.access_control):
        raise HTTPException(status_code=403)
    return note


@router.post("/notes/{id}/update")
async def update_note(id: str, user=Depends(get_verified_user)):
    note = Notes.get_by_id(id)
    if note.user_id != user.id and not has_access(user.id, "write", note.access_control):
        raise HTTPException(status_code=403)
    return Notes.update(id)


@router.delete("/notes/{id}/delete")
async def delete_note(id: str, user=Depends(get_verified_user)):
    note = Notes.get_by_id(id)
    if note.user_id != user.id and not has_access(user.id, "write", note.access_control):
        raise HTTPException(status_code=403)
    return Notes.delete(id)


@router.get("/notes/{id}/history")
async def get_note_history(id: str, user=Depends(get_verified_user)):
    note = Notes.get_by_id(id)
    if note.user_id != user.id and not has_access(user.id, "read", note.access_control):
        raise HTTPException(status_code=403)
    return note.history


@router.post("/notes/{id}/pin")
async def pin_note(id: str, user=Depends(get_verified_user)):
    note = Notes.get_by_id(id)
    return Notes.pin(id)


@router.get("/notes/{id}/admin-export")
async def export_note(id: str, user=Depends(get_admin_user)):
    return Notes.get_by_id(id)
'''


def test_python_fastapi_route_without_check_is_flagged(tmp_path):
    leads = audit(_repo(tmp_path, {"backend/routers/notes.py": PY_ROUTER, "backend/routers/other.py": "x = 1\n"}))
    by_name = {l.function: l for l in leads}
    assert by_name["pin_note"].confidence == "high"
    assert by_name["pin_note"].object_ref
    # An admin-only dependency is a different, stronger gate: not high.
    assert by_name["export_note"].confidence == "low"
    assert "depends:get_admin_user" in by_name["export_note"].other_guards


PHP_CONTROLLER = '''<?php
class ProjectController extends Controller
{{
{methods}
}}
'''
PHP_GUARDED = '''    public function {name}(Project $project)
    {{
        $this->authorize('{ability}', $project);
        return view('projects.{name}', compact('project'));
    }}
'''


def test_php_controller_method_without_authorize_is_flagged(tmp_path):
    methods = "".join(PHP_GUARDED.format(name=n, ability=a)
                      for n, a in (("show", "view"), ("edit", "update"), ("update", "update"), ("destroy", "delete")))
    methods += '''    public function archive(Project $project)
    {
        $project->archive();
        return back();
    }
'''
    controller = PHP_CONTROLLER.format(methods=methods)
    leads = audit(_repo(tmp_path, {"app/Http/Controllers/ProjectController.php": controller,
                                   "app/Http/Controllers/HomeController.php": "<?php\n"}))
    lead = next(l for l in leads if l.function == "archive")
    assert lead.confidence == "high"


def test_php_class_level_guard_covers_methods(tmp_path):
    methods = "".join(PHP_GUARDED.format(name=n, ability=a)
                      for n, a in (("show", "view"), ("edit", "update"), ("update", "update"), ("destroy", "delete")))
    methods += '''    public function archive(Project $project)
    {
        return back();
    }
'''
    controller = PHP_CONTROLLER.format(methods=methods).replace(
        "class ProjectController", "#[IsGranted('ROLE_ADMIN')]\nclass ProjectController")
    leads = audit(_repo(tmp_path, {"app/Http/Controllers/ProjectController.php": controller}))
    assert all(l.confidence == "low" for l in leads)


def test_cli_audit_json(tmp_path, capsys):
    repo = _go_project(tmp_path)
    assert main(["acme/items", "--clone-path", str(repo), "--audit", "--format", "json",
                 "--min-confidence", "high"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["mode"] == "audit"
    assert [l["function"] for l in payload["leads"]] == ["itemGitFetch"]
    assert payload["leads"][0]["line"] > 0


def test_cli_audit_sarif_has_line(tmp_path, capsys):
    repo = _go_project(tmp_path)
    assert main(["acme/items", "--clone-path", str(repo), "--audit", "--format", "sarif",
                 "--min-confidence", "high"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    region = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 3


def _php_controller(extra_method: str, guarded=(("show", "view"), ("edit", "update"), ("update", "update"),
                                                ("destroy", "delete"))) -> str:
    methods = "".join(PHP_GUARDED.format(name=n, ability=a) for n, a in guarded)
    return PHP_CONTROLLER.format(methods=methods + extra_method)


def test_php_guard_in_trait_two_calls_down_counts(tmp_path):
    """Snipe-IT: adjustQuantity -> adjustQuantityAsJson -> runAdjustQuantity -> authorize."""
    controller = _php_controller('''    public function adjust(Project $project)
    {
        return $this->adjustAsJson($project);
    }
''').replace("{\n", "{\n    use HandlesAdjust;\n", 1)
    trait = '''<?php
trait HandlesAdjust
{
    protected function runAdjust(Project $project)
    {
        $this->authorize('update', $project);
    }

    protected function adjustAsJson(Project $project)
    {
        $this->runAdjust($project);
        return response()->json([]);
    }
}
'''
    leads = audit(_repo(tmp_path, {"app/Http/Controllers/ProjectController.php": controller,
                                   "app/Http/Traits/HandlesAdjust.php": trait}))
    assert "adjust" not in {l.function for l in leads}


def test_php_form_request_authorize_counts_unless_it_returns_true(tmp_path):
    method = '''    public function archive(ArchiveProjectRequest $request, Project $project)
    {
        $project->archive();
        return back();
    }
'''
    def run(authorize_body: str, sub: str):
        req = f'''<?php
class ArchiveProjectRequest extends FormRequest
{{
    public function authorize(): bool
    {{
        {authorize_body}
    }}
}}
'''
        return audit(_repo(tmp_path / sub, {"app/Http/Controllers/ProjectController.php": _php_controller(method),
                                            "app/Http/Requests/ArchiveProjectRequest.php": req}))
    assert "archive" not in {l.function for l in run("return $this->user()->can('update', $this->project);", "a")}
    assert "archive" in {l.function for l in run("return true;", "b") if l.confidence == "high"}


def test_request_shape_checks_are_not_access_checks(tmp_path):
    """Formie: requirePostRequest() in most actions is not authorization."""
    action = '''    public function action{n}()
    {{
        $this->requirePostRequest();
        $id = $this->request->getParam('id');
        return $this->asJson([]);
    }}
'''
    body = "".join(action.format(n=n) for n in ("Save", "Delete", "Reorder", "Duplicate"))
    body += '''    public function actionEdit()
    {
        $id = $this->request->getParam('id');
        return $this->renderTemplate('x');
    }
'''
    leads = audit(_repo(tmp_path, {"src/controllers/ThingsController.php": PHP_CONTROLLER.format(methods=body)}))
    assert leads == []


def test_craft_allow_anonymous_actions_are_public_by_design(tmp_path):
    action = '''    public function action{n}()
    {{
        $this->requirePermission('formie-manageForms');
        $id = $this->request->getParam('id');
        return $this->asJson([]);
    }}
'''
    body = "    protected array|bool|int $allowAnonymous = [\n        'refresh-tokens',\n    ];\n"
    body += "".join(action.format(n=n) for n in ("Save", "Delete", "Reorder", "Duplicate"))
    body += '''    public function actionRefreshTokens()
    {
        $id = $this->request->getParam('id');
        return $this->asJson([]);
    }
'''
    leads = audit(_repo(tmp_path, {"src/controllers/FormsController.php": PHP_CONTROLLER.format(methods=body)}))
    assert "actionRefreshTokens" not in {l.function for l in leads}


def test_laravel_route_group_middleware_downgrades(tmp_path):
    controller = _php_controller('''    public function archive(Project $project)
    {
        $project->archive();
        return back();
    }
''')
    routes = '''<?php
Route::group(['middleware' => ['auth', 'authorize:superuser']], function () {
    Route::post('projects/{project}/archive',
        [ProjectController::class, 'archive']
    );
});
'''
    leads = audit(_repo(tmp_path, {"app/Http/Controllers/ProjectController.php": controller,
                                   "routes/web.php": routes}))
    lead = next(l for l in leads if l.function == "archive")
    assert lead.confidence != "high"
    assert any("superuser" in r for r in lead.route_guards)


def test_admin_module_route_for_signed_in_users_is_not_high(tmp_path):
    """open-webui: per-user valves in an admin-only router are user-facing by design."""
    route = '''

@router.get("/functions/{{id}}/{name}")
async def {name}(id: str, user=Depends(get_admin_user)):
    return Functions.get_by_id(id)
'''
    src = "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n"
    src += "".join(route.format(name=n) for n in ("get_fn", "update_fn", "delete_fn", "toggle_fn"))
    src += '''

@router.get("/functions/{id}/user/valves")
async def get_user_valves(id: str, user=Depends(get_verified_user)):
    return Functions.get_user_valves(id, user.id)
'''
    leads = audit(_repo(tmp_path, {"backend/routers/functions.py": src}))
    lead = next(l for l in leads if l.function == "get_user_valves")
    assert lead.confidence == "medium"


def test_vocabulary_for_role_and_access_helpers():
    from regression_hunter.gitfix import looks_like_guard
    for name in ("IsSystemAdmin", "UserIsProjectMember", "CheckProjectAccess", "verifyProjectPermission",
                 "respondAdminRequired", "EnforceConversationAccess"):
        assert looks_like_guard(name), name
    for name in ("IsSystemReady", "CheckHealth", "getAdminEmail"):
        assert not looks_like_guard(name), name


def test_java_custom_access_annotation_counts(tmp_path):
    """A custom @CheckProjectAccess annotation under a multi-line @ApiResponses block."""
    method = '''
    @ApiResponses({{
            @ApiResponse(responseCode = "200", description = "ok")
    }})
    @CheckProjectAccess(projectIdParam = "projectId")
    @GetMapping("/projects/{{projectId}}/{name}")
    public ResponseEntity<String> {name}(@PathVariable Long projectId) {{
        return ResponseEntity.ok(service.{name}(projectId));
    }}
'''
    body = "".join(method.format(name=n) for n in ("summary", "members", "settings", "status"))
    body += '''
    @GetMapping("/projects/{projectId}/report")
    public ResponseEntity<String> report(@PathVariable long projectId) {
        return ResponseEntity.ok(service.report(projectId));
    }
'''
    src = "@RestController\npublic class ProjectController {\n" + body + "}\n"
    leads = audit(_repo(tmp_path, {"api/src/main/java/app/controller/ProjectController.java": src}))
    assert [(l.function, l.confidence) for l in leads] == [("report", "high")]


def test_go_filter_to_accessible_ids_is_a_check(tmp_path):
    batch = '''package items

func (h *Handler) itemBatch(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
	id, _ := request.RetrieveNumericRouteVariableValue(r, "id")
	allowed, _ := h.Perms.GetAccessibleWorkspaceIDs(id)
	return response.JSON(w, allowed)
}
'''
    router = GO_ROUTER.replace("h.itemStatus(w, r)", 'h.Handle("/items/batch", httperror.LoggerHandler(h.itemBatch))')
    leads = audit(_go_project(tmp_path, {"api/items/item_batch.go": batch, "api/items/handler.go": router}))
    lead = next(l for l in leads if l.function == "itemBatch")
    assert lead.confidence == "low" and "filter:GetAccessibleWorkspaceIDs" in lead.other_guards
