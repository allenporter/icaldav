---
name: code-review
description: >-
  Reviews code PRs and local diffs in icaldav against layer boundaries,
  CalDAV/WebDAV RFC edge cases, security/concurrency safety, AGENTS.md hygiene,
  docstring contracts, and test proportionality using a 5-point rubric. Use
  when reviewing an open PR, auditing a local branch diff, or running pr-loop
  Stage 4.
---

# Code Review Skill

Follow this workflow to review an open PR, a local branch diff, or a `pr-loop`
Stage 4 diff in `icaldav`. Refer to `AGENTS.md`,
`.agent/rules/caldav-architecture.md`, and `docs/rfcs/rfc*.txt` rather
than duplicating their rules here.

## Step 1: Map Scope & Check Layering

1. Inspect the diff and file list:
   ```bash
   git diff --stat origin/main...HEAD
   git diff origin/main...HEAD
   ```
   *(For an open GitHub PR, use `gh pr diff <pr>` and `gh pr view <pr>`.)*
2. Verify focus and repo hygiene (`AGENTS.md` §1): single cohesive change,
   no unrelated refactors, no oversized multi-concern PRs that should be split,
   no speculative "last 10%" complexity (unrequested warning logs, unused
   error-reporting surfaces, or gratuitous signature churn), and no incidental
   `uv.lock` diffs.
3. Check module boundaries (`AGENTS.md` §3):
   - Server handlers (`icaldav/server/handlers/`) MUST NOT import `xml.etree`
     directly; XML parsing/serialization belongs in `icaldav/xml/` and domain
     evaluation belongs in `icaldav/engine/`.
   - Core engine (`icaldav/engine/`) MUST NOT import `aiohttp`, `xml`, or
     `icaldav.xml` (no `engine` ↔ `xml` cycles).
   - Storage implementations (`icaldav/store/`) MUST NOT import `aiohttp` or
     `xml` / `icaldav.xml` / `icaldav.server`.
   - **Monolith & duplication guard**: flag new features appended onto
     already-large modules (>600 lines) or new `tests/spec/` support/schema
     modules exceeding 650 lines when cohesive submodules fit better, duplicated
     handler routing/precondition trees, or client domain policy embedded in
     `icaldav/xml/`.
   - Keep `icaldav/__init__.py` minimal (prefer canonical submodule imports),
     and use flat module names (no `_private.py` modules under `icaldav/`; gate
     public visibility via `__all__`).
   - **Extend existing data models over parallel structures**: question new
     parallel types, stores, or pipelines when extending existing domain, XML,
     or store objects would solve the problem directly. For multi-phase epics,
     flag abstractions that leave a required dependency stranded across a layer
     boundary or defer an unresolved incompatibility to a later phase.
   - **Public API cohesion & clean signatures**: verify a new capability uses
     one idiomatic, consistent pattern across sibling entry points rather than
     mixing competing styles, mutating out-parameters, returning weird
     multi-type unions (e.g., `Result | web.Response` instead of raising an
     error), using unnecessary callback inversion when direct data flow is
     simpler, or adding unnecessary default arguments.
   - **Question flawed abstractions**: if a change papers over a shared-role
     hack or broken existing API with sentinels or complex shims, flag the
     underlying design flaw rather than accepting the workaround.
   - **Clean data flow & type precision**: flag side-effecting output channels
     smuggled through read-only contexts, magic sentinel keys, or widened
     `Any` types used to pass metadata across layers.

## Step 2: Run Fresh-Context Adversarial Audit

Invoke a fresh read-only `research` subagent (no authoring bias) against the
diff — passing `git diff --stat` and the changed file list in the prompt so
it skips scope-discovery turns. **Model tiering (required):** pass
`Model="flash"` for docs, packaging, test-only, mechanical diffs, and **all
Pass-2 re-audits**; use `Model="inherit"` only for Pass-1 audits of non-trivial
production, protocol, concurrency, security, or public API diffs. Check:

1. **CalDAV/WebDAV RFC & spec correctness**: verify verbatim normative
   `MUST`/`SHOULD`/`MAY` wording in `docs/rfcs/rfc*.txt` (RFC 4791, 4918,
   3744, 6578, 5397, 6638), `StrEnum` policy modeling in
   `tests/spec/oracle_policy.py` where RFCs permit multiple compliant behaviors,
   exact wire behavior (status codes, XML namespaces, ETag/sync-token
   semantics, preconditions), and **iCalendar / `ical` boundaries**: challenge
   any new `ical` workaround, raw `ParsedComponent` bypass,
   `TODO(allenporter/ical#...)`, or `xfail` blaming `ical` by checking (a)
   whether the input is valid RFC 5545 (not a test bug), (b) whether `ical`'s
   behavior is intentional library design or RFC 5545 conformance (inspect
   installed `ical` source/behavior), and (c) whether any single-component
   helper stays consistent with `ical`'s `Timeline` /
   `FilteredRecurrenceIterable` path (no filter-monotonicity contradictions).
2. **Security, concurrency, resource safety & hot-path performance
   (`.agent/rules/caldav-architecture.md`)**:
   untrusted-input bounds (XML depth/DTD/XXE, Clark-notation tag matching,
   request/href limits, recurrence bounds), fail-closed auth and ACL evaluation,
   ETag/sync-token/tombstone transaction atomicity, cross-component atomicity
   when mutations span a base store and optional sidecars (no TOCTOU gaps
   between lock/precondition checks and writes), lock/`If`-header enforcement,
   atomic file writes and permissions, race/TOCTOU risks, leaked sessions/file
   descriptors, and hot-path regressions in `icaldav/xml/` or `icaldav/engine/`
   (e.g., redundant full-DOM parses or per-line regexes where a single boundary
   check suffices).
3. **Contract consistency & simplicity**: no dead state, silent fallbacks,
   unreachable branches, suppressions (`# type: ignore`, `# noqa`), `C901 > 8`,
   over-engineered locking/state machines (prefer a single `asyncio.Lock`),
   speculative `isinstance(..., bool)` runtime type guards, hand-rolled
   helpers where `aiohttp`/`ical`/stdlib already provides one, widened `Any`
   signatures / sentinel keys, mutable state in read-only contexts, competing
   public APIs, or convention mismatches across sibling layers (e.g., half-open
   vs inclusive ranges, URL re-parsing vs raw path normalization, or wrappers
   that bypass the base client they compose).
4. **Diff minimalism & scope-split check**: explicitly answer: *(a) What
   20–30% of this diff can be deleted or simplified (e.g., collapsing repeated
   boilerplate, table-driving repetitive branches, or removing wrappers/shims
   with no real caller) without losing required behavior?* and *(b) Does this
   diff bundle distinct logical changes (such as unrelated xfail burndowns)
   that should be split into separate PRs?*

## Step 3: Audit Docstrings, PR Description & Test Proportionality

1. **Docstrings & comments (`AGENTS.md` §4)**: verify public/method docstrings
   describe the caller-facing contract in plain English without leaking
   internal mechanics, with non-obvious *why* rationale stated once in a brief
   inline comment (flag decorative section-banner "AI-slop" comments and
   repeated version/issue boilerplate across code, docs, and tests).
2. **PR description**: when reviewing an open PR (skipped for pre-PR local
   diffs), verify the description explains in plain English what was broken or
   missing before, what the change does behaviorally (and states upfront if the
   PR is test-only), why tradeoffs were chosen, and what tests cover — rather
   than dumping file-by-file symbol lists.
3. **Tests (`AGENTS.md` §5)**: verify tests live in the matching
   `test_<module>.py` (and `tests/spec/` for protocol/spec changes), assert
   exact observable wire/domain behavior without silent normalization, reuse
   shared fixtures instead of duplicating setup, avoid `_assert_*` wrappers,
   `if/else` conditionals inside test bodies, pytest `monkeypatch` (use
   `unittest.mock.patch` instead), and patching private internals, and stay
   proportional in both diff size and wall-clock
   runtime to their bug-finding ROI (extending existing tests rather than
   duplicating them or adding synthetic stub subclasses for contrived edge
   cases).

## Step 4: Verify & Triage Findings

1. Validate lint, types, architecture, RFC coverage, and tests:
   - Local branch: run `./script/lint && ./script/test -q` (skip if `pr-loop`
     Stage 3 already passed on the exact same tree, and re-run after any
     review fixes); confirm zero errors and clean `uv.lock`.
   - Open PR: run `gh pr checks <pr>` and confirm all CI checks pass.
2. Classify each finding before making or requesting edits:
   - **Blocking**: bugs, RFC/spec violations, security/concurrency defects,
     regressions, layer violations, architectural or API design flaws (parallel
     object hierarchies, competing public APIs, mutating out-parameters, or
     mutable output state in read-only contexts), hot-path performance
     regressions, oversized multi-concern PRs that should be split, or failing
     CI/checks.
   - **High-Signal Non-Blocking**: clear simplifications, cutting speculative
     "last 10%" bloat (e.g., noisy warnings + `caplog` plumbing, gratuitous
     signature churn), plain-English docstring/PR description fixes, removing
     decorative AI-slop comments, or trimming redundant/slow/bloated tests.
   - **Deferred / Skipped**: contrived edge cases requiring speculative shims
     or synthetic stub tests, or out-of-scope refactors.

## Step 5: Grade and Emit the Report

Score the diff using the 5-point rubric and emit the structured report from
[rubric.md](./references/rubric.md). **Ship bar: 9–10 with no `0`s.**
