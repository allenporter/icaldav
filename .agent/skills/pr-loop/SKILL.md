---
name: pr-loop
description: >-
  Closed-loop engineering workflow for taking items from docs/WORLD_CLASS_CHECKLIST.md
  through Deep Review & Plan, Hostile Plan Review, Implementation, Verification Gate,
  Hostile Diff Review, and PR creation.
---

# World-Class PR Engineering Loop

Follow this closed-loop procedure for each item in `docs/WORLD_CLASS_CHECKLIST.md`.
Never skip a gate. Every defect caught at a gate should tighten the suite (test, invariant, or lint rule) so the defect class cannot recur.

## Stage 0: Pick & Isolate
1. Sync `main` (`git checkout main && git pull --ff-only origin main`).
2. Pick **one** pending item from `docs/WORLD_CLASS_CHECKLIST.md` and create a focused feature branch (`git checkout -b <type>/<slug>`).
3. Keep the PR strictly scoped to that single cohesive problem (no drive-by refactors).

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

## Stage 5: Ship & Update Checklist
1. Update the item's status in `docs/WORLD_CLASS_CHECKLIST.md` (or mark it done upon merge).
2. Commit cleanly, push the branch, and open a PR against `main` via `gh pr create --base main`.
3. Once merged, sync `main`, delete the merged branch, and advance to the next checklist item.
