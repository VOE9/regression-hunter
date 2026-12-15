# Methodology

## The idea

When a maintainer fixes a missing-authorization (or similarly structural)
bug, the fix almost always lives in one function, in one file. If that
function has siblings — other files in the same directory, or other
functions handling the same kind of resource elsewhere in the codebase —
there is a real, recurring chance that the same missing check exists in
one of them too, simply because nobody thought to check every sibling
when writing the original fix.

This is not a hypothesis. It is a pattern with a name (**variant
analysis**) and a body of published research and industry practice behind
it:

- Semgrep's engineering blog describes exactly this technique for finding
  more instances of a known vulnerability class across a codebase after
  one instance is found: ["Finding More Zero Days Through Variant
  Analysis"](https://semgrep.dev/blog/2025/finding-more-zero-days-through-variant-analysis/).
- Academic work on the Linux kernel found and characterized this exact
  failure mode at scale — patches that update only a subset of
  structurally similar code locations while leaving others unpatched
  ("Characteristics, Root Causes, and Detection of Incomplete Security Bug
  Fixes in the Linux Kernel," 2025).
- It is also simply what this project's own author did by hand, twice, in
  the course of researching two different real projects before building
  this tool: found `portainer/portainer`'s GHSA-cqpq-2fgr-8mvc (a missing
  authorization check on `customtemplate_file.go`), noticed its sibling
  file `customtemplate_git_fetch.go` in the same directory never received
  the equivalent check, and confirmed it live against a locally-built,
  unmodified copy of the real server. It was reported privately and is now
  published as [GHSA-6r22-33xp-p9xp](https://github.com/portainer/portainer/security/advisories/GHSA-6r22-33xp-p9xp).
  `go-gitea/gitea`'s own advisory
  history (84 published advisories at the time of writing, several
  explicitly titled "sibling endpoint not covered" or "incomplete fix")
  shows this is not a one-off pattern — it is one of the most common ways
  real, mature, actively-audited projects still end up with a residual
  vulnerability after a genuine, good-faith fix.

## The pipeline

1. **Fetch.** Pull every published GitHub Security Advisory for the
   target repository via the public API.
2. **Extract a fix signature.** Parse each advisory's own text — GitHub
   Security Advisories very often include an "Affected Code" section with
   a vulnerable snippet and a "secure reference" / fixed snippet, plus an
   explicit file path. From the fixed snippet, extract identifiers that
   look like protective calls (authorization checks, scope checks, policy
   gates — see `PROTECTIVE_KEYWORDS` in `extract.py` for the exact
   keyword list, which is intentionally broad and cross-language).
3. **Search for siblings.** In a local clone of the target repository,
   check files in the same directory as the advisory's origin file for
   the presence of those same protective symbols. A file that handles the
   same kind of resource but contains none of them is a high-confidence
   candidate. A secondary, lower-confidence pass searches the whole repo
   for files whose path matches several of the advisory's own topic
   keywords.
4. **Report, not conclude.** Every candidate is presented for manual
   review with an explicit confidence tier and a plain statement that most
   candidates will be false positives. This tool never claims to have
   found a vulnerability — only a place worth a human reading it.

### Since 0.2: the fix commit replaces the guess

Steps 2 and 3 above describe the text-only pipeline, kept as a fallback
(`--text-only`). By default, 0.2 first reads the advisory's real fix commit:

- **Locating it.** OSV.dev references (commit URLs for this repository only),
  then `git log --grep` for the GHSA/CVE id, then the range between the fixed
  release and the release before it. In a sample of 60 access-control
  advisories from the GitHub Advisory Database, 49 (82%) linked a fix commit
  on OSV. Kimai and Shopper publish none; for them the version range works.
- **Reading guards from the diff.** Only symbols *added* by the commit, in
  non-test source files, that were not already in the removed lines of the
  same file. The enclosing function comes from git's own hunk headers, with
  git's language drivers (golang, php, python, java, ...) switched on.
- **Scoring peers** (`consensus.py`). File level:
  `0.40·min(similarity/0.5, 1) + 0.35·consensus + 0.25·missing_fraction`,
  halved when the handler shape differs, and capped at `medium` unless the
  call-profile similarity to the fixed file is at least 0.30 (`TWIN_SIMILARITY`).
  Function level: `0.55·consensus + 0.45·missing_fraction`; `high` needs
  consensus ≥ 0.6. Route tables: `0.65·consensus + 0.35·missing_fraction`;
  `high` needs consensus ≥ 0.75 across ≥ 4 tables, and a table registering
  no state-changing route is downgraded to `low`.

These weights are heuristics, calibrated on the cases below, not fitted on
a labelled dataset. Treat the score as a reading order.

### Validation (2026-12-14)

| Case | Input | Result |
| --- | --- | --- |
| Portainer 2.45.4 (vulnerable to GHSA-6r22-33xp-p9xp) | `--ghsa GHSA-cqpq-2fgr-8mvc` only | Fix commit `97c8553e2062` found by version range; `customtemplate_git_fetch.go` is the only `high` (0.89) |
| Portainer 2.45.5 (fixed) | same | no `high` candidate; `customtemplate_git_fetch.go` drops to `medium` (0.43) |
| Synthetic Go package (tests) | fix adds a link-share deny branch to 3 of 4 `CanUpdate` | the 4th, `Bot.CanUpdate`, is `high`; untouched `CanRead` not reported |

On four real projects with many access-control advisories (Vikunja, Kimai,
Shopper, nginx-ui; 37 advisories), the fix commit could be read for 20.
Manual triage of every `high` lead found these false-positive classes, now
partly handled:

- **Read-only route tables** (nginx-ui: four routers registering only GETs
  flagged for a step-up middleware). Handled: downgraded to `low`.
- **Text-only "high" leads** (Kimai: 59 from the 0.1 heuristic). Handled:
  text-derived leads are capped at `medium`.
- **Class-level guards** (Kimai: `#[IsGranted]` on the controller class
  protects every action). Handled: a peer whose class declares an
  attribute/annotation guard (`#[IsGranted]`, `@PreAuthorize`, `[Authorize]`,
  DRF `permission_classes`, Django auth mixins, Laravel constructor
  middleware) is downgraded to `low`.
- **Same name, different job** (Snipe-IT: `storeLicense` on a kit controller
  and on a checkout-request controller). Handled: function-level `high`
  needs body similarity ≥ 0.20 to the fixed function.
- **Equivalent checks under another name** (Snipe-IT: `Gate::allows('view')`
  where the fix used `$this->authorize`; a one-line action whose helper does
  the check). Handled: the function and the local methods it calls are
  searched for any recognised guard, and a hit downgrades the lead.
- **POST routes that only read** (nginx-ui: `POST public_key -> GetPublicKey`).
  Handled: a route table whose mutating-verb routes all point at
  `Get*/Preview*/Analyze*...` handlers counts as read-only.

Second round (2026-12-15), six projects, 58 advisories: after these changes
the tool reports 2 `high` leads (one file, two advisories sharing a fix),
down from 14, and the Portainer validation is unchanged. No `high` lead in
this round was a vulnerability; the remaining one is a low-impact hardening
gap. That is the expected outcome on heavily audited projects, and the
precision numbers, not a find, are what this round measured.
- **Collection endpoints** (Portainer `list`): handled by requiring a twin.

### Third round (2026-12-15): ten projects

Added a fourth comparison level, **sibling methods inside the fixed file**:
handlers in the same class with the same first-parameter type (`Context ctx`)
that the fix did not touch and that carry none of its guards. `high` needs a
shared resource noun with a fixed method (`listRoles` fixed, `subscribeRoles`
not) and at least half the handlers guarded. This is the pattern of Yamcs
GHSA-fwww-cp23-7f5g (WebSocket handlers omitting checks their REST siblings
enforce).

False-positive classes found and handled in this round:

- **Checks through a same-class helper** called without `this.` (Yamcs:
  every TimeCorrelationApi handler calls `verifyService()`, which checks the
  privilege; the helper is package-private). Bare calls to methods defined
  in the same file are followed one level.
- **Middleware applied where a Go router is mounted** (nginx-ui:
  `backup.InitSetupRouter(setup)` with `setup := root.Group("/setup",
  middleware.SetupAuthRequired())`). The mount site is found with `git grep`.
- **Non-entry-point methods** (Winter: protected form-widget builders).
  `private`/`protected` methods and Python `_helpers` are not handlers.
- **Check implementations** (Yamcs: lines added inside `Context.checkAnyObjectPrivilege`
  and `User.hasAnyObjectPrivilege`, which the same fix calls elsewhere).
  Evidence inside a function the fix also calls is dropped.

Result: 10 projects, 74 advisories, fix commit read for 41; 3 `high` leads
remain, all read by hand, none a vulnerability. Portainer validation unchanged.

## Audit mode (0.3, 2026-12-15): no advisory needed

Five rounds of advisory-driven runs found no reportable bug, for a reason
that showed in the triage: a project that publishes advisories sweeps the
whole class after each one (TeamPass and daptin added project-wide helpers
and use them everywhere). Choosing targets by their advisories chose the
best-defended code.

Audit mode keeps the peer-consensus idea and drops the advisory: the
majority of a directory's handlers is the reference. It is scored as
0.45·consensus + 0.25·(no other check) + 0.20·(reads an object named in the
request) + 0.10·(not a collection/public endpoint), then capped by the
rules in the README.

Calibration: run on the 19 projects already triaged in rounds 1–5, where
every lead was known. The first run gave 40 `high` leads; each was read,
its false-positive class named, and the class handled:

| Class | Example | Handling |
| --- | --- | --- |
| Request-shape checks | Formie `requirePostRequest()` | not an access check |
| Check in a trait, two calls down | Snipe-IT `adjustQuantity` → `runAdjustQuantity` → `authorize` | traits followed, depth 2 |
| FormRequest authorization | Laravel `AdjustQuantityRequest::authorize()` | counts unless it returns `true` |
| Declared anonymous actions | Craft `$allowAnonymous = ['refresh-tokens']` | skipped |
| Admin router, user-facing route | open-webui per-user valves | `medium` at most |
| Large mixed controller directories | Snipe-IT `Controllers/` (40 controllers) | controller's own convention first |
| Group middleware | Laravel `Route::group(['middleware' => …])`, Go `adminRouter.Use(AdminAccess)` | downgraded |
| Helpers that take the request | Portainer `respondFromCache(w, r)` | Go functions must be used as a value |
| Error classifiers | `k8serrors.IsForbidden(err)` | not a check |
| Self-scoped, sign-in, list and dropdown endpoints | `getCurrentUserInfo`, `StartPortalLogin`, `GetChannels`, `selectlist` | `medium` at most |

After calibration: 0 `high` on 17 of the 19 projects, Portainer 2.45.4 → only
the real bug.

First new-target round: 8 active multi-user projects with a security policy
and 0–3 published advisories. Leads were read by hand. They led to one
confirmed missing-authorization bug and two low-severity access-control
gaps. They go to the maintainers privately; projects and details are
withheld here until fixes are published.

## Why "candidates for review," never "findings"

The bug bounty and open-source security community has a documented,
worsening problem with AI-assisted tools generating large volumes of
low-quality, unverified vulnerability reports that overwhelm triage
capacity (see the README for sources). A tool that outputs "vulnerability
found" without a human reading the actual code is part of that problem,
not a solution to it. This tool is deliberately scoped to do less than
that: narrow a codebase with hundreds of files down to a handful worth a
researcher's actual attention, and stop there. The verification step —
reading the flagged file, understanding whether the missing check
actually matters in context, and building a real proof of concept — stays
a human task, on purpose.

## Known limitations (read before trusting a "0 candidates" result)

- **A fix that adds no recognisable guard is invisible.** If the fix
  narrows a query, changes a data filter, or calls a check whose name is
  outside the vocabulary in `gitfix.py`, there is nothing to compare peers
  against, and the tool falls back to the advisory text.
- **Advisory text quality varies** (text fallback only). Extraction depends
  on the advisory being well-written with a clear vulnerable/fixed code pair.
  Terse advisories, or ones that describe a fix only in prose, yield a
  `FixSignature` with no protective symbols — and, correctly, no
  candidates. That is a limit of this tool, not evidence the project has
  no similar bugs elsewhere.
- **Keyword matching is not semantic.** `PROTECTIVE_KEYWORDS` is a
  substring heuristic. It will both miss real protective calls that don't
  match any keyword, and occasionally flag identifiers that merely share
  a keyword substring without being a security check at all. Always read
  the candidate file — never the tool's confidence label — before
  deciding anything.
- **A generic, pervasive project vocabulary produces noisy repo-wide
  matches.** If the resource an advisory describes is central to the
  whole project (e.g. "stack" in a project about deploying stacks), the
  repo-wide keyword pass will surface many weak, `low`-confidence
  candidates. This is expected; they are labeled accordingly and are the
  lowest-priority tier to review.
- **This tool has no notion of programming-operation type.** It does not
  know that a `create_x.go` handler legitimately doesn't need the same
  "does the caller own this existing resource" check that a `get_x.go`
  handler does. Expect same-directory, high-confidence candidates that
  are false positives for exactly this reason — reviewing them is fast,
  but budget a few minutes per advisory for it.
