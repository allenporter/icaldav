# Agent Handoff & Execution Blueprint

Onboarding and verification guide for contributors and agents resuming work on `icaldav`. See [../CONTRIBUTING.md](../CONTRIBUTING.md) for end-to-end developer workflows, [../ARCHITECTURE.md](../ARCHITECTURE.md) for the module DAG, storage protocols, and full command reference, and [../AGENTS.md](../AGENTS.md) for engineering and PR hygiene rules.

## 1. Environment & Verification Quickstart

Run the standard test and lint gates at the start of a session:

```bash
./script/test && ./script/lint
```

`./script/lint` runs `pre-commit` (`ruff`, `ty`, `codespell`, `yamllint`, and standard file checks), `./script/check-architecture`, `./script/check-rfc-coverage`, and `./script/check-predicate-quality --ratchet`.

For live requirement counts and per-RFC maturity status, run `./script/check-rfc-coverage --details`.

## 2. Active Tracks

| Track | Goal | Docs & Verification | Current State |
|---|---|---|---|
| Track 1: Architecture | Decouple WebDAV HTTP handlers from XML parsing and serialization via pure IR dataclasses and evaluators in `icaldav/engine/`. | [architecture-design-space.md](architecture-design-space.md), [architecture-roadmap.md](architecture-roadmap.md), `./script/check-architecture` | Phases 1–4 complete (`icaldav/engine/models.py`, `properties.py`, `reports.py`, and decoupled XML codecs; 0 violations, 0 legacy handler imports). Phase 5 (optional JSCalendar / RFC 8984 content negotiation backed by `ical`) remains future work. |
| Track 2: RFC Compliance | Advance remaining `prototype` and `not_implemented` RFC requirements to `production_grade`, maintain clean-room verification in `tests/spec/`, and burn down external compliance-suite failures. | [rfcs/RUBRIC.md](rfcs/RUBRIC.md), [server-roadmap.md](server-roadmap.md), [rfcs/status/](rfcs/status/), [rfcs/status/index.yaml](rfcs/status/index.yaml), [rfcs/](rfcs/), `./script/check-rfc-coverage --details`, `./script/check-compliance` | See [server-roadmap.md](server-roadmap.md) for feature status and remaining gaps, and `./script/check-rfc-coverage --details` for live counts. Track external CI baseline failures in [litmus-baseline.md](litmus-baseline.md), [caldavtester-baseline.md](caldavtester-baseline.md), and [caldav-server-tester-baseline.md](caldav-server-tester-baseline.md). |

Use `./script/check-rfc-coverage --details`, the YAML files in [rfcs/status/](rfcs/status/), and open GitHub issues as the source of truth for remaining RFC work.
