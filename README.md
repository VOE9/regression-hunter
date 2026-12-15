# regression-hunter

Finds candidate locations where a project's own previously-published
security fix may not have been applied to a structurally similar
("sibling") piece of code elsewhere in the same codebase — a pattern
security researchers call **variant analysis**.

Since 0.3 it also has an **audit mode** that needs no advisory at all:
in each directory of request handlers it learns the access check most of
them make, and lists the handlers that make none of it (see
[Audit mode](#audit-mode)).

**This tool does not find vulnerabilities.** It produces a short,
ranked list of files worth a human researcher's attention, drawn from a
project's own security advisory history. See [METHODOLOGY.md](METHODOLOGY.md)
for the technique, its grounding in published research, and its honest
limitations.

## Why this exists

Two problems, both documented in the bug bounty / open-source security
community:

1. **Target and lead selection is hard**, especially for researchers
   without years of experience in a specific codebase — a lot of time
   goes into reading code that turns out to be fine.
2. **Triage capacity is now a bigger bottleneck than researcher supply**,
   and AI-assisted tools that flood programs with unverified, low-quality
   submissions make this worse, not better.

This tool is built to help with the first problem without contributing to
the second: it narrows a large codebase down to a short list grounded in
something concrete (the project's *own* prior fixes), and it stops there
— verification, judgment, and the actual report stay a human's job.

## Install

```bash
pip install -r requirements.txt
```

Optional: set `GITHUB_TOKEN` to raise the GitHub API rate limit from
60/hour to 5000/hour — matters for repositories with dozens of advisories.
Advisory data is cached under `~/.cache/regression-hunter` (override with
`REGRESSION_HUNTER_CACHE`), so re-runs cost no requests.

## How it reads a fix (0.2)

Earlier versions guessed the fix from the advisory's prose. Version 0.2
reads **the fix itself**:

1. **Find the fix commit.** In order: commit links in the advisory's OSV.dev
   record (no token needed; most GitHub advisories have one), commits whose
   message names the GHSA/CVE id, and finally the commits between the
   release that fixed the advisory and the release before it, restricted to
   the files the advisory names (or, without names, to commits whose message
   reads like a security change). Release commits that bundle many fixes are
   read only in the files the advisory names.
2. **Read the guards it added**, from `git show`: access-check calls
   (`UserCanAccessResource`, `isGranted`, `CanUpdate`, `RequireAdmin`...),
   decorators and PHP attributes (`@login_required`, `#[IsGranted]`),
   refusal identifiers (`ErrGenericForbidden`, `AccessDeniedException`) and
   Go type-assertion deny branches (`a.(*LinkSharing)`), together with the
   function each was added in.
3. **Compare against peers**, at the finest level available:
   - *Function level*: every same-named function in the package (the fix
     rejected link shares in `Team.CanUpdate`; does `Bot.CanUpdate`?).
   - *File level*: handlers in the same directory, scored by **peer
     consensus** (how many already use the guard), **handler shape** (same Go
     receiver / base class / decorator family) and **twin similarity** (does
     the file do the same work as the fixed one). `high` requires a twin.
   - *Route-table level*: when the fix guarded a `router.go`/`urls.py`/
     `routes.php`, the route tables of sibling modules; tables that register
     only reads are downgraded.
4. Fall back to the advisory text only when no fix commit can be read, and
   cap those leads at `medium`.

Validated on the case this tool was built from: on Portainer 2.45.4 (before
the sibling was fixed), given only `GHSA-cqpq-2fgr-8mvc`, it locates the fix
commit by version range and ranks `customtemplate_git_fetch.go` as the only
`high` candidate (score 0.89). On 2.45.5 (after the fix) it reports no `high`
candidate. See METHODOLOGY.md for the numbers and known false-positive classes.

## Usage

```bash
# You choose what to clone and where — this tool never clones for you.
# A blobless clone keeps history (needed to find fixes by version) small:
git clone --filter=blob:none https://github.com/<owner>/<repo>.git /path/to/clone

python3 -m regression_hunter <owner>/<repo> --clone-path /path/to/clone

# Specific advisories only, via OSV.dev: no GitHub API call at all
python3 -m regression_hunter <owner>/<repo> --clone-path /path/to/clone \
    --ghsa GHSA-xxxx-xxxx-xxxx --ghsa GHSA-yyyy-yyyy-yyyy

# SARIF for GitHub code scanning / VS Code SARIF viewer, or JSON for scripts
python3 -m regression_hunter <owner>/<repo> --clone-path /path/to/clone --format sarif --out rh.sarif
```

Options:

```
--audit                                      no advisory: flag handlers that skip their directory's own access check
--ghsa GHSA-ID                               analyse only these advisories (repeatable), read from OSV.dev
--min-severity {critical,high,medium,low}   only consider advisories at or above this severity
--limit N                                    process at most N advisories (default 20, most severe/recent first)
--min-confidence {high,medium,low}           hide candidates below this confidence
--format {md,json,sarif}                     report format (default md)
--out FILE                                   write the report to FILE instead of stdout
--text-only                                  ignore fix commits; use only the advisory text (0.1 behaviour)
--no-fetch                                   never fetch a missing fix commit from origin
--offline                                    use only cached advisory data; no network
```

## Audit mode

```bash
python3 -m regression_hunter <owner>/<repo> --clone-path /path/to/clone --audit --min-confidence medium
```

Advisory-driven mode only helps projects that have published advisories, and
those projects have usually swept the bug class already. Audit mode drops the
advisory. It reads every request handler it recognises:

| Stack | Recognised as a handler |
| --- | --- |
| Go | `(w http.ResponseWriter, r *http.Request)`, gin / echo / fiber / fastglue contexts, lxd-style `(…, r *http.Request) response.Response`; only if something passes it as a value (a route), not just calls it |
| Python | `@router.get/post/…`, `@app.route`, `@api_view`, `@action`; `(self, request, …)` in view modules |
| Java / Kotlin | `@Get/Post/…Mapping`, JAX-RS `@GET`/`@Path`, `(Context ctx, …)` API classes |
| PHP | public methods of `*Controller` classes, `#[Route]`, single-action `__invoke` classes |
| C# | `[HttpGet]`/`[HttpPost]`/`[Route]` actions |

For each one it collects the access checks it makes: calls, decorators and
annotations, FastAPI `Depends(...)`, ownership and role comparisons, checks
in helpers up to two calls down (including PHP traits), Laravel FormRequest
`authorize()`, and filters to accessible ids. Then, per directory (Go-style
one-handler-per-file) and per controller file, it finds the check that at
least 60% of the handlers make, and lists the ones that make none.

A lead is `high` only when the convention is a named check (not just a
`Forbidden` response), the handler reads an object named in the request, its
name is not a list/create/login/public endpoint, it makes no other check,
and its route is not wrapped in a guarding middleware (route lines, Go
sub-router `.Use(...)`, enclosing Laravel `Route::group` middleware).
Authentication alone (`Depends(get_verified_user)`, `AuthenticatedAccess`,
`RequireAuth`) is not counted as a check.

Validation, with no advisory given: Portainer **2.45.4** → one `high`,
`customtemplate_git_fetch.go`, the file of GHSA-6r22-33xp-p9xp;
**2.45.5** (fixed) → none.

## Worked example

Run against `portainer/portainer`'s own real advisory history:

```bash
python3 -m regression_hunter portainer/portainer --clone-path ./portainer
```

Advisory `GHSA-cqpq-2fgr-8mvc` (CVE-2026-44884) fixed a missing
authorization check in `customtemplate_file.go`. This tool independently
flags its sibling file in the same directory, `customtemplate_git_fetch.go`,
as a **high-confidence candidate**, without being told in advance.

That candidate was then checked by hand against a running build, confirmed
to have the same missing template-level authorization check, and reported
privately to the maintainers. It is now published as
[GHSA-6r22-33xp-p9xp](https://github.com/portainer/portainer/security/advisories/GHSA-6r22-33xp-p9xp)
(Moderate; fixed in Portainer 2.45.5 and 3.2.0), which describes it as an
incomplete fix of CVE-2026-44884.

That result is what this tool is for: it would have gotten a researcher
to the right file directly, instead of by manually reading the advisory
and every sibling in that directory.

## Scope and responsible use

Only use this against repositories you are authorized to test, per their
own security policy. This tool only reads a local clone and calls the
public GitHub API for advisory metadata — it never scans, exploits, or
contacts any running instance of the target software. Always follow the
target project's documented disclosure process for anything you decide,
after manual verification, is real.
