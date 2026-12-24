# Agent Handoff & Execution Blueprint

This document serves as the master onboarding and execution guide for fresh AI agents or human developers resuming work on `icaldav`.

---

## 1. Environment & Verification Quickstart

Upon starting a new session, run the verification commands:

```bash
./script/test && ./script/lint
```

This runs:
* All unit, loopback, and compliance tests (`pytest`)
* Code quality linters (`ruff`, `ty`, `codespell`, `yamllint`)
* **Track 1 Linter**: `./script/check-architecture` (verifies layer isolation; currently **0 violations, 0 legacy handler imports**)
* **Track 2 Coverage Reporter**: `./script/check-rfc-coverage` (verifies groundtruth requirements and production maturity)

---

## 2. Track 1: Architecture & IR Engine (Phases 1–4 Complete)

* **Goal**: Decouple WebDAV HTTP route handlers from XML parsing/formatting via the 3-Layer Intermediate Representation (IR) Engine (`icaldav/engine/`).
* **Design Spec**: [architecture-design-space.md](architecture-design-space.md)
* **Roadmap & Task List**: [architecture-roadmap.md](architecture-roadmap.md)
* **Verification Tool**: `./script/check-architecture`
* **Status**: Phases 1–4 are complete (`icaldav/engine/models.py`, `icaldav/engine/core.py`, pure engine unit tests, decoupled XML codecs, and 0 legacy handler XML imports). Phase 5 (optional CalDAV JSCalendar / RFC 8984 content negotiation backed by `ical`) remains future work; jCal / RFC 7265 was explicitly dropped.

---

## 3. Track 2: Specification Compliance & Formal Verification

* **Goal**: Fulfill the remaining groundtruth RFC requirements (RFC 4791, 4918, 3744), add formal/differential verification (`tests/spec/`), and validate against external compliance suites (`litmus`, `caldavtester`).
* **Maturity Rubric**: [rfcs/RUBRIC.md](rfcs/RUBRIC.md)
* **Server Roadmap**: [server-roadmap.md](server-roadmap.md)
* **Groundtruth Requirements Database**: [rfcs/status/](rfcs/status/)
* **Mirrored RFC Texts**: [rfcs/](rfcs/)
* **Verification Tool**: `./script/check-rfc-coverage`

### Remaining RFC Requirements (6 / 46):
* **RFC 4791**: `calendar-description` (`REQ-4791-5.2.1-1`), `calendar-timezone` (`REQ-4791-5.2.2-1`), `free-busy-query` REPORT (`REQ-4791-7.10-1`).
* **RFC 3744**: Granular per-resource ACEs & privilege inheritance (`REQ-3744-5.5-1`), `ACL` HTTP method (`REQ-3744-9.3-1`).
* **RFC 4918**: WebDAV Level 2 resource locking (`LOCK`/`UNLOCK`, `REQ-4918-9.10-1`).

---

## 4. Summary Status Table

| Track | Master Spec / ADR | Task Roadmap | Automated Tool | Current State |
|---|---|---|---|---|
| **Track 1: Architecture** | [architecture-design-space.md](architecture-design-space.md) | [architecture-roadmap.md](architecture-roadmap.md) | `./script/check-architecture` | Phases 1–4 Complete (0 legacy imports, 0 violations). |
| **Track 2: RFC Compliance** | [rfcs/RUBRIC.md](rfcs/RUBRIC.md) | [server-roadmap.md](server-roadmap.md) | `./script/check-rfc-coverage` | 87.0% Spec Coverage (40/46 `production_grade`, 0 `prototype`, 6 `not_implemented`). |
