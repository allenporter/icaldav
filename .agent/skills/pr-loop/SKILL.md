---
name: pr-loop
description: >-
  Closed-loop engineering workflow for taking a GitHub issue (or focused task)
  through Deep Review & Plan, Hostile Plan Review, Implementation, Verification
  Gate, Hostile Diff Review, and PR creation.
---

# PR Engineering Loop

Follow this closed-loop procedure for each GitHub issue or focused task.
Never skip a gate. Every defect caught at a gate should tighten the suite (test, invariant, or lint rule) so the defect class cannot recur.

## Stage 0: Pick & Isolate
1. If a dedicated git worktree and branch were already prepared for this task, work exclusively inside that worktree and skip branch creation (never touch another worktree's checkout).
2. Otherwise, sync `origin/main` (`git fetch origin main`), check open PRs (`gh pr list --state open`) to avoid duplicating work already in flight, and isolate the work in a dedicated branch/worktree (e.g., `git worktree add -b <type>/<slug> ../<repo>-issue-<N> origin/main`, or `git checkout -b <type>/<slug> origin/main` when working solo).
3. Pick **one** open issue and keep the PR strictly scoped to that single cohesive problem (no drive-by refactors).

## Stage 1: Deep Review & Mini-Plan
1. Read all affected production, spec, and test files (and verbatim RFC sections in `docs/rfcs/rfc*.txt` if protocol behavior is touched).
2. Formulate a concise implementation plan listing:
   - Exact files to modify/create
   - Layer boundaries & invariants (`icaldav/server/` no `xml.etree`; `icaldav/store/` no `aiohttp`/`xml.etree`)
   - Edge cases, concurrency/security implications, and exact tests to add.
3. **Scope, abstraction & 90%-solution check (pause if needed):**
   - If a multi-part issue spans several independent areas (risking a large multi-concern PR), propose splitting it into smaller sequential PRs.
   - **Question flawed abstractions early**: if the fix would force sentinel fields, shared-role hacks, or awkward callback shims around an existing API flaw, propose a clean redesign (breaking changes are welcome pre-1.0) rather than layering workarounds.
   - Prefer the minimal 90% solution that satisfies real callers today: challenge speculative "nice-to-have" bullets in an issue (such as extra warning logs + `caplog` plumbing, or rich error-reporting APIs with no consumer yet) rather than implementing them by default.
   - If unresolved API, scope, or behavioral tradeoffs remain, explain the options and their practical implications in plain English (`AGENTS.md` §6) and confirm with the user before writing code.
4. For non-trivial design or protocol changes, run a quick read-only `research` subagent to hostile-review the plan before writing code.

## Stage 2: Implement & Test
1. Make minimal, idiomatic edits with zero `# type: ignore` or `# noqa` suppressions and `C901 <= 8`:
   - Reuse existing public contracts, `aiohttp`/`ical`/stdlib primitives, and simple concurrency (e.g., one `asyncio.Lock`) rather than hand-rolling helpers, parallel hooks, defensive `getattr(...)` fallbacks, or gratuitous signature churn.
   - Return a single cohesive type (raise typed/HTTP exceptions on error paths instead of `Result | web.Response` unions), trust static types instead of speculative `isinstance(..., bool)` guards, and omit unnecessary default arguments.
   - **Hot-path performance**: in `icaldav/xml/` and `icaldav/engine/`, avoid redundant DOM parses or per-line regexes where a single boundary check suffices.
   - **Concise, non-repetitive comments**: state non-obvious *why* rationale once in a brief inline comment at the behavior site (do not repeat issue/version numbers across docstrings, comments, and tests, and avoid decorative AI-style section-banner comments).
2. Add focused unit tests matching the module under test (`foo.py` -> `test_foo.py`) and/or clean-room spec tests in `tests/spec/`:
   - Reuse shared fixtures cleanly, and avoid `_assert_*` wrappers, `if/else` conditionals inside test bodies (split into separate focused tests instead), and `monkeypatch.setattr` on private helpers.
   - Keep test runtime proportional to bug-finding ROI (check wall-clock impact when adding sweep, matrix, or fuzz tests).

## Stage 3: Automated Verification Gate
Run all checks and fix every error before advancing:
```bash
export PATH="$HOME/.local/bin:$PATH"
ruff check .
ruff format --check .
ty check --extra-search-path "$HOME/.local/lib/python3.14/site-packages"
./script/check-architecture
./script/check-rfc-coverage
pytest -q -k "not test_parse_multistatus_xml"
```
Ensure `uv.lock` is not dirtied (`git diff --name-only`).

## Stage 4: Adversarial Code Review
1. Run the `code-review` skill (`.agent/skills/code-review/SKILL.md`) against `git diff origin/main` (ship bar: 9–10 with no `0`s).
2. Fix every **Blocking** and **High-Signal Non-Blocking** finding from the report, leave **Deferred / Skipped** items out of the PR, and re-run Stage 3.

## Stage 5: Ship & Close Issue
1. Commit cleanly, push the branch, and open a PR against `main` via `gh pr create --base main` referencing `Closes #<issue>`.
2. **Write a plain-English PR description** aimed at a human reviewer:
   - Lead with `Closes #<issue>`.
   - Under **What changed / What this fixes**, explain in plain English what was broken or missing before ("Previously, ...") and what the change does behaviorally — avoid file-by-file symbol dumps.
   - If the PR is **test-only** (e.g., production code on `main` already handled the issue), state that clearly in the opening sentence so the reviewer knows why no production code changed.
   - Briefly summarize what the tests cover and any deliberate out-of-scope follow-ups.
3. Verify GitHub Actions CI passes (`gh pr checks --watch`). If any check fails, diagnose, fix, push, and re-verify until all checks are green before reporting the PR as ready for review.
4. Once merged, remove any temporary worktree/branch and sync `main`.
