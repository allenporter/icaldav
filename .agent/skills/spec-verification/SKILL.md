---
name: spec-verification
description: >-
  End-to-end workflow for adding or updating clean-room RFC spec invariants,
  policy modes, and live compliance tests in tests/spec/. Use when working on
  formal verification, RFC compliance suites, oracle_policy.py, or burning down
  xfail spec defects.
---

# Clean-Room RFC Spec Verification Workflow

Follow this procedure when adding a new RFC invariant group or policy mode in `tests/spec/`.

## 1. Ground Requirements in Verbatim RFC Text
- Delegate a read-only `research` subagent to read the mirrored RFCs (`docs/rfcs/rfc*.txt`) and separate:
  1. Verbatim normative `MUST` / `SHOULD` / `MAY` requirements (with section and line numbers).
  2. Genuine RFC-allowed variations (`SHOULD` / `SHOULD NOT` / `MAY`) and RFC-silent or ambiguous edge cases where a server must make a concrete behavior choice (candidate `PolicyConfig` modes).
  3. Current `icaldav` implementation status (what will pass vs. `xfail(strict=True)`).

## 2. Hostile-Review Policy Modes Before Coding
- Add a `StrEnum` mode in `tests/spec/oracle_policy.py` for genuine RFC-allowed variations (`SHOULD` / `SHOULD NOT` / `MAY`) or RFC-silent / ambiguous protocol choices where a server must pick a concrete behavior.
- Run a hostile `research` subagent on proposed policy modes before writing code to catch false dichotomies:
  - Prefer permissive alternative names (`MAY_CHANGE`, `MAY_OMIT`, `MAY_ROTATE`) when the RFC permits but does not require the alternative.
  - Do not add a policy knob when an unconditional RFC `MUST` invariant suffices.
  - Keep policy-independent `MUST` rules (e.g., RFC 6578 §3.5.1 ETag change -> sync-collection report) unconditional.

## 3. Author Invariants, Predicates, and Live Compliance Tests
- Add JSON specs in `tests/spec/invariants/I-<GROUP>-NNN.json` with positive and negative examples covering every predicate branch.
- **RFC citation gotcha:** Every citation requires 1-based `line_start` / `line_end` and the exact enclosing `section` in `docs/rfcs/rfc*.txt`. Mirrored RFC texts also have line-wrap hyphens (e.g., `Multi- Status`, `CALDAV:is-not- defined`); copy quotes verbatim from that exact line span so `verify_citation()` passes.
- **Bridge gotchas:**
  - `VerbatimPropstat.errors` contains serialized `<error>` XML strings — parse with `ET.fromstring` to inspect child precondition tags.
  - XML 1.0 §2.11 normalizes `\r\n` to `\n` inside element text (e.g., `CALDAV:calendar-data`).
  - Never silently overwrite duplicate/conflicting entries when extracting wire data into dicts.
- Always pair `xfail(strict=True)` burndowns with non-xfail passing controls; never trap security or non-leak assertions inside an `xfail` test.

## 4. Audit Every `xfail(strict=True)` With `--runxfail`
Run:
```bash
./script/test --runxfail --tb=line tests/spec/<compliance_test_file>.py
```
Confirm every `xfail` fails for the exact documented `icaldav` defect and **not** a bug in the test fixture, request XML, or assertion helper.

## 5. Run a Hostile Adversarial Review Before Opening the PR
Invoke a read-only `research` subagent against `git diff main` and new files to audit:
- RFC accuracy of every citation, policy mode, and predicate branch.
- Zero-fixup bridge rules (`tests/spec/AGENTS.md`) and clean-room JSON (no internal `icaldav` class names).
- Passing controls and `--runxfail` failure reasons.

Fix all blocking findings and re-run the full verification command from `project_development` before committing.

## 6. Keep PRs Small and Safe From Stacked Auto-Close
- Split large spec groups into narrow, standalone PRs against `main`.
- If PRs are stacked, always retarget child PRs (`gh pr edit <child> --base main`) **before** merging/deleting the parent branch so GitHub does not auto-close the child PR.
