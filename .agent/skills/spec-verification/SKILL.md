---
name: spec-verification
description: >-
  End-to-end workflow for adding or updating clean-room RFC spec invariants,
  policy modes, and live compliance tests in tests/spec/. Use when working on
  formal verification, RFC compliance suites, oracle_policy.py, or burning down
  xfail spec defects.
---

# Clean-Room RFC Spec Verification Workflow

Follow this closed-loop 4-phase pipeline when moving from mirrored RFC text to verified server/client compliance:

1. **Phase 1 — RFC → Tracked Rules** (`docs/rfcs/status/rfc*.yaml`): mechanically enforced by `./script/check-rfc-coverage` (100% of normative `MUST`/`SHALL`/`REQUIRED` sections accounted for via `sections`, `covers`, or `non_applicable_sections`).
2. **Phase 2 — Rules → Clean-Room JSON Invariants & Predicates** (`tests/spec/invariants/I-*.json`, `tests/spec/predicates/`): mechanically verified by `verify_citation()`, JSON example tests, policy-sensitivity checks, `./script/check-predicate-quality`, and RFC-citation matching in `./script/check-rfc-coverage`.
3. **Phase 3 — Invariants → Realistic Input Data & Live Drivers** (`tests/spec/compliance/`, `tests/spec/pbt/`, `tests/spec/differential/`): mechanically verified by AST live-call scanning, directory/marker AST boundary gates in `tests/spec/harness/test_schema.py`, 100% `Spec %` enforcement on `status: implemented` REQs, `Diff/PBT` tracking, and `xfail` gating in `./script/check-rfc-coverage` (plus `tests/spec/harness/test_rfc_coverage.py`), and `--runxfail` audits.
4. **Phase 4 — `xfail` Burndown → Implementation** (`icaldav/`): executed via `pr-loop` and graded by `.agent/skills/code-review/references/rubric.md`; upgrade YAML `maturity` from `prototype` to `production_grade` only after all linked invariants pass without `xfail` **and** their predicate modules have no uncovered/masked checks (warnings are reported by `./script/check-rfc-coverage` from `_UNCOVERED_RATCHET` / `_MASKED_RATCHET` in `script/check-predicate-quality`).

Semantic quality across Phases 1–3 is graded against [rubric.md](./references/rubric.md) (ship bar: **5–6/6 with no `0`s**).

## 1. Ground Requirements in Verbatim RFC Text (Phase 1)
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
- Add focused JSON specs in `tests/spec/invariants/I-<GROUP>-NNN.json` (one cohesive protocol rule per invariant; avoid bundling unrelated properties or sharing one invariant across mixed `production_grade` and `prototype` `REQ-*`s) with positive and negative examples covering every predicate branch.
- Ensure every `operation["kind"]` defined in `I-*.json` is exercised by at least one live compliance test in `tests/spec/compliance/test_*_compliance.py` (not only offline JSON examples).
- **RFC citation gotcha:** Every citation requires 1-based `line_start` / `line_end` and the exact enclosing `section` in `docs/rfcs/rfc*.txt`. Mirrored RFC texts also have line-wrap hyphens (e.g., `Multi- Status`, `CALDAV:is-not- defined`); copy quotes verbatim from that exact line span so `verify_citation()` passes.
- **Bridge gotchas:**
  - `VerbatimPropstat.errors` contains serialized `<error>` XML strings — parse with `ET.fromstring` to inspect child precondition tags.
  - XML 1.0 §2.11 normalizes `\r\n` to `\n` inside element text (e.g., `CALDAV:calendar-data`).
  - Never silently overwrite duplicate/conflicting entries when extracting wire data into dicts.
  - Never call `await request.read()` inside an `aiohttp` test middleware to inspect streaming `PUT` bodies — it exhausts `request.content.iter_any()` before the handler reads the upload. Use `aiohttp.TraceConfig.on_request_chunk_sent` on the client session to capture exact wire request bytes without touching the server stream.
- **iCalendar fixture validity (RFC 5545):** Do not invent `.ics` syntax from RFC 4791 prose/tables alone (e.g., RFC 4791 §7.7 allows non-standard components in `CALDAV:calendar-data`, but RFC 5545 §3.6 only permits `X-*` components directly under `VCALENDAR`, not inside `VEVENT`; RFC 4791 §7.10 mentions `STATUS: x-name`, which RFC 5545 §3.8.1.11 disallows). Verify positive `.ics` fixtures and `I-*.json` trees are valid RFC 5545 (use RFC 9073 `VLOCATION`/`PARTICIPANT` for non-`VALARM` `VEVENT` subcomponents) and keep invalid iCalendar strictly in negative/robustness tests.
- Always pair `xfail(strict=True)` burndowns with non-xfail passing controls; never trap security or non-leak assertions inside an `xfail` test.

## 4. Audit Every `xfail(strict=True)` With `--runxfail`
Run:
```bash
./script/test --runxfail --tb=line tests/spec/compliance/<compliance_test_file>.py
```
Confirm every `xfail` fails for the exact documented `icaldav` defect and **not** a bug in the test fixture, request XML, or assertion helper — specifically checking that any `ical` parse/validation rejection is not caused by an RFC 5545-invalid fixture.

## 5. Run a Hostile Adversarial Review Against the Rubric Before Opening the PR
Invoke a fresh read-only `research` subagent against `git diff origin/main` and new files to grade Phases 1–3 using [rubric.md](./references/rubric.md) (**ship bar: 5–6/6 with no `0`s**), explicitly auditing:
- **Phase 1 (Clause honesty & granularity)**: `covers:` is narrow/cohesive (no mega-umbrella buckets) and does not hide unimplemented `MUST`s; `non_applicable_sections` reasons are strictly boilerplate/client-only/deployment; YAML `status`/`maturity` matches actual code.
- **Phase 2 (Semantic fidelity & scope)**: verbatim RFC citations, permissive `PolicyConfig` modes, clean-room JSON (no internal `icaldav` class names), narrow per-rule invariant scope (no mixed `production_grade`/`prototype` sharing or unrelated property bundles), multi-branch positive + realistic failure negative examples, XML grammar/§17 extensibility rules where XML applies, and zero uncovered/masked checks on new or promoted `production_grade` predicate modules.
- **Phase 3 (Input matrix & wire fidelity)**: every `operation["kind"]` in `I-*.json` is exercised live (not only in offline JSON examples), cross-cutting grammar & HTTP matrices from [rubric.md](./references/rubric.md) (XML §14/§17, `Method × ResourceKind × Depth`, ACL-before-existence/§8.1, `Cache-Control`/validators), zero-fixup bridge rules (`tests/spec/AGENTS.md`), passing controls, and `--runxfail` failure reasons.

Fix all blocking findings and re-run `./script/check-rfc-coverage --details`, `./script/check-predicate-quality --module <module> --details` (for touched predicate modules), and the verification checks from `project_development` before committing.

## 6. Treat External Compliance Oracles as Blindspot Diagnostics
- When `litmus`, `CalDAVTester`, or `caldav-server-tester` uncovers a failure, treat it as evidence of a gap in our clean-room specs rather than patching production symptoms directly: reproduce and encode the missing invariant, predicate branch, or cross-cutting matrix case in `tests/spec/` first, then fix the server against the spec gate.
- When implementing a newer RFC that explicitly `Updates:` an earlier RFC (e.g., RFC 7809 updating RFC 4791 §4.1), run `./script/check-caldav-server-tester --check-baseline` (and check `CalDAVTester` in CI) so any intentional baseline shifts or harness dependency gaps are caught and documented in the same PR.

## 7. Keep PRs Small and Safe From Stacked Auto-Close
- Split large spec groups into narrow, standalone PRs against `main`.
- If PRs are stacked, always retarget child PRs (`gh pr edit <child> --base main`) **before** merging/deleting the parent branch so GitHub does not auto-close the child PR.
