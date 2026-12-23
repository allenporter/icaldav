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
2. Otherwise, sync `origin/main` (`git fetch origin main`) and isolate the work in a dedicated branch/worktree (e.g., `git worktree add -b <type>/<slug> ../<repo>-issue-<N> origin/main`, or `git checkout -b <type>/<slug> origin/main` when working solo).
3. Pick **one** open issue and keep the PR strictly scoped to that single cohesive problem (no drive-by refactors).

## Stage 1: Deep Review & Mini-Plan
1. Read all affected production, spec, and test files (and verbatim RFC sections in `docs/rfcs/rfc*.txt` if protocol behavior is touched).
2. Formulate a concise implementation plan listing:
   - Exact files to modify/create
   - Layer boundaries & invariants (`icaldav/server/` no `xml.etree`; `icaldav/store/` no `aiohttp`/`xml.etree`)
   - Edge cases, concurrency/security implications, and exact tests to add.
3. For non-trivial design or protocol changes, run a quick read-only `research` subagent to hostile-review the plan before writing code.

## Stage 2: Implement & Test
1. Make minimal, idiomatic edits with zero `# type: ignore` or `# noqa` suppressions and `C901 <= 8`.
2. Add focused unit tests matching the module under test (`foo.py` -> `test_foo.py`) and/or clean-room spec tests in `tests/spec/`.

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

## Stage 4: Hostile Adversarial Diff Review
1. Invoke a fresh read-only `research` subagent against `git diff main` to audit:
   - RFC / protocol correctness and edge cases
   - Security, concurrency, and resource-leak risks
   - Test quality (no silent normalization, no vacuous assertions)
   - CI compatibility (Ruff formatting, `yamllint`, `codespell`, `ty`).
2. Fix **every BLOCKING finding** (and clean low-risk non-blocking findings), then re-run Stage 3.

## Stage 5: Ship & Close Issue
1. Commit cleanly, push the branch, and open a PR against `main` via `gh pr create --base main` referencing `Closes #<issue>`.
2. **Write a plain-English PR description** aimed at a human reviewer:
   - Lead with `Closes #<issue>`.
   - Under **What changed / What this fixes**, explain in plain English what was broken or missing before ("Previously, ...") and what the change does behaviorally — avoid file-by-file symbol dumps.
   - If the PR is **test-only** (e.g., production code on `main` already handled the issue), state that clearly in the opening sentence so the reviewer knows why no production code changed.
   - Briefly summarize what the tests cover and any deliberate out-of-scope follow-ups.
3. Verify GitHub Actions CI passes (`gh pr checks --watch`). If any check fails, diagnose, fix, push, and re-verify until all checks are green before reporting the PR as ready for review.
4. Once merged, remove any temporary worktree/branch and sync `main`.
