"""
Offline extraction test using the REAL text of GHSA-cqpq-2fgr-8mvc
(portainer/portainer), captured earlier in this project's own research,
so this test doesn't depend on network access.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from regression_hunter.extract import build_fix_signature
from regression_hunter.models import Advisory

REAL_DESCRIPTION = r"""
## Summary
A missing authorization vulnerability in the Custom Template file endpoint (`GET /api/custom_templates/{id}/file`) allows any authenticated user to read the file content of any custom template by enumerating sequential integer IDs, bypassing Resource Control access restrictions.

## Affected Code
The `customTemplateFile` handler in `api/http/handler/customtemplates/customtemplate_file.go` (lines 30-53) retrieves a custom template by its numeric ID and returns the file content without performing any authorization check.

All other custom template endpoints properly verify access:

| Endpoint | Method | Authorization Check |
|----------|--------|-------------------|
| `/api/custom_templates/{id}` | GET (inspect) | `userCanEditTemplate()` + `UserCanAccessResource()` |

**Vulnerable code** (`customtemplate_file.go:30-53`):
```go
func (handler *Handler) customTemplateFile(w http.ResponseWriter, r *http.Request) *httperror.HandlerError {
    customTemplateID, _ := request.RetrieveNumericRouteVariableValue(r, "id")
    customTemplate, _ := handler.DataStore.CustomTemplate().Read(portainer.CustomTemplateID(customTemplateID))
    fileContent, _ := handler.FileService.GetFileContent(customTemplate.ProjectPath, entryPath)
    return response.JSON(w, &fileResponse{FileContent: string(fileContent)})
}
```

**Secure reference** (`customtemplate_inspect.go:50-75`):
```go
canEdit := userCanEditTemplate(customTemplate, securityContext)
hasAccess := authorization.UserCanAccessResource(securityContext.UserID, teamIDs, resourceControl)
if !canEdit && !hasAccess {
    return httperror.Forbidden("Access denied to resource", httperrors.ErrResourceAccessDenied)
}
```
"""

advisory = Advisory(
    ghsa_id="GHSA-cqpq-2fgr-8mvc",
    cve_id="CVE-2026-44884",
    summary="Missing authorization on custom template file endpoint exposes template content",
    description=REAL_DESCRIPTION,
    severity="medium",
)

sig = build_fix_signature(advisory)

print("origin_file:", sig.origin_file)
print("protective_symbols:", sig.protective_symbols)
print("resource_keywords:", sig.resource_keywords)

assert sig.origin_file == "api/http/handler/customtemplates/customtemplate_file.go", sig.origin_file
assert "userCanEditTemplate" in sig.protective_symbols, sig.protective_symbols
assert "authorization.UserCanAccessResource" in sig.protective_symbols, sig.protective_symbols
assert "httperror.Forbidden" in sig.protective_symbols, sig.protective_symbols
assert "template" in sig.resource_keywords, sig.resource_keywords
print("\nALL ASSERTIONS PASSED")
