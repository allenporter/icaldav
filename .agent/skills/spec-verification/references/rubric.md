# Spec Verification Phase Rubric & Report Template

Use this rubric during fresh-context hostile reviews of RFC status YAML updates, clean-room JSON invariants, predicates, and live compliance tests (`tests/spec/`).

**Why this exists:** Mechanical CI checks (`./script/check-rfc-coverage`, `verify_citation()`, AST live-call and `xfail` scans, `--runxfail`) enforce structural completeness. This rubric scores the **semantic judgments** that scripts cannot enforce across Phases 1–3. *(Phase 4 — implementation fixes and `xfail` burndowns in `icaldav/` — is graded by `.agent/skills/code-review/references/rubric.md`.)*

Score each phase touched by the change from `0` to `2` (`6` points total when all three phases apply). **Ship bar: 5–6/6 (or 100% of applicable phases >= 1, at most one `1`) with no `0`s.**

---

## Phase 1–3 Grading Rubric

| Phase | 0 (Needs Rework) | 1 (Acceptable, Gaps Remain) | 2 (Ship-Ready) |
| :--- | :--- | :--- | :--- |
| **1. RFC → Tracked Rules** (`docs/rfcs/status/*.yaml`) | `covers:` hides an unimplemented `MUST` under an `implemented`/`production_grade` parent, bundles unrelated clauses into an oversized umbrella bucket, `non_applicable_sections` punts a real server `MUST`, or `status`/`maturity` contradicts actual code | All normative sections honestly classified; minor wording imprecision or missing issue link on a known `partial` gap | Every normative `MUST` in scope is honestly reflected in `status`/`maturity`, `covers:` is narrow and bundles only cohesive clauses of matching status, `non_applicable_sections` reasons are strictly boilerplate/client-only/deployment, and gaps link to tracking issues |
| **2. Rules → JSON Invariants & Predicates** (`tests/spec/invariants/I-*.json`, `tests/spec/predicates/`) | Predicate tests a watered-down subset of the `MUST`, bundles unrelated properties/rules or shares one invariant across mixed `production_grade`/`prototype` `REQ-*`s, bakes in an implicit assumption instead of a `PolicyConfig` mode for a `SHOULD`/`MAY`/silent choice, leaks `icaldav` internals into JSON, or has trivial/missing negative examples | Core `MUST` captured and examples pass, but thin positive/negative branch coverage (e.g., single happy-path positive example) or one minor edge-case branch untested | Predicate faithfully encodes one cohesive normative `MUST` group (uncoupled across maturities), models RFC-allowed variations cleanly via permissive `PolicyConfig` modes (`MAY_*`), stays 100% clean-room, and pairs multi-branch positive examples with realistic protocol failure negative examples |
| **3. Invariants → Input Data & Live Drivers** (`tests/spec/test_caldav_*_compliance.py`, `caldav_bridge.py`) | Only drives a single happy-path fixture (missing obvious methods, resource kinds, auth roles, iCalendar edge cases, or `operation["kind"]` branches only tested in offline JSON), uses RFC 5545-invalid iCalendar in positive fixtures/invariants or blames `ical` in an `xfail` for rejecting invalid iCalendar, silently normalizes wire output in the bridge, traps security/non-leak checks inside an `xfail`, or has an `xfail` failing for a test-fixture bug | Exercises main paths and has passing controls alongside `xfail(strict=True)`, but misses one secondary input dimension (e.g., ordinary collection or non-owner role) | Exercises every `operation["kind"]` in `I-*.json` live and drives the full relevant input matrix below against the live server with zero bridge fixups, pairs every `xfail(strict=True)` with passing controls, and `--runxfail` confirms every `xfail` fails for the exact documented `icaldav` defect |

---

## Phase 3 Input-Matrix Checklist

Before grading Phase 3 a `2`, verify the live compliance tests cover every dimension relevant to the RFC section under test:

- **HTTP methods**: every method governed by the clause (e.g., `PROPFIND` and `OPTIONS` as well as `GET` on discovery/ACL clauses; `COPY`/`MOVE` as well as `PUT` on write preconditions).
- **Resource kinds**: root `/`, `/principals/<user>/`, calendar collections, ordinary `MKCOL` collections, leaf `.ics` resources, and unmapped URLs.
- **Auth & ACL roles**: anonymous/unauthenticated, resource owner, authenticated non-owner (with and without explicit grant/deny ACEs).
- **Realistic iCalendar payloads** (when filtering/validation/recurrence applies): RFC 5545-valid positive fixtures covering `VEVENT` + `VTODO` + `VJOURNAL` (and `VFREEBUSY`/`VALARM` where applicable), `RRULE`/`RDATE`/`EXDATE`, `RECURRENCE-ID` overrides (matching `DTSTART` value type and floating/aware kind, including cross-TZ and `RANGE`), floating `DATE-TIME` and `VALUE=DATE`, embedded `VTIMEZONE` and DST transition days, with malformed/RFC 5545-invalid payloads isolated in negative/robustness tests.
- **Wire fidelity**: exact status codes, `<DAV:error>` precondition child tags, `Cache-Control` / `ETag` / `DAV` headers, and `207 Multi-Status` `propstat` separation (`200` vs `403` vs `404`).
- **Randomized / differential coverage (for stateful or evaluator clauses)**: stateful protocols (locks, ACLs, sync, copy/move) and combinatorial evaluators (`calendar-query`, `free-busy-query`, `If` headers) are paired with Hypothesis or `ReferenceCalDavOracle` tests carrying `@pytest.mark.spec_invariant(...)` so `./script/check-rfc-coverage` records `Diff/PBT` coverage.

---

## Report Template

```markdown
# Spec Verification Review Report

**Scope**: <PR or branch/files reviewed>
**Overall Score**: <X>/6 — <SHIP | REVISE>

## Phase Breakdown

| Phase | Score | Notes |
| :--- | :---: | :--- |
| 1. RFC → Tracked Rules | /2 | |
| 2. Rules → JSON Invariants & Predicates | /2 | |
| 3. Invariants → Input Data & Live Drivers | /2 | |

## Mechanical Verification
- `./script/check-rfc-coverage --details`: <PASS/FAIL + Spec & Diff/PBT summary>
- `./script/check-predicate-quality --module <module> --details`: <kill rate / uncovered count for touched predicates>
- `./script/test tests/spec/`: <PASS/FAIL>
- `./script/test --runxfail --tb=line <compliance_file>`: <verified xfail reasons / N/A>

## Blocking Findings
1. ...

## High-Signal Non-Blocking Findings
1. ...
```
