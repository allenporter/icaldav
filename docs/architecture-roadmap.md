# Architecture Refactoring Roadmap & Task List (Historical)

> [!NOTE]
> Phases 1–4 are complete (0 legacy XML handler violations). For the live architecture and verification commands, see [`../ARCHITECTURE.md`](../ARCHITECTURE.md).

Progress tracking and task breakdown for decoupling WebDAV handlers from XML serialization via the Intermediate Representation (IR) Engine (`icaldav/engine/`).

---

## 1. Refactoring Goals
1. **Decouple Handlers from XML**: Handlers in `icaldav/server/handlers/` MUST NOT import `xml.etree` or parse/format XML strings directly.
2. **Introduce Core WebDAV Engine (`icaldav/engine/`)**: Pure domain logic operating on strongly-typed Request/Response IR dataclasses with **zero HTTP and zero XML dependencies**.
3. **Pluggable Serialization**: Keep XML framing (`icaldav/xml/`) decoupled from domain logic so alternative wire/API layers (e.g. REST/JSON or CalDAV `application/jscalendar+json` content negotiation backed by `ical`) can be added without modifying engine or handler logic.
4. **Zero New Architecture Violations**: Enforce layer isolation using `./script/check-architecture` in CI.

---

## 2. Phase Breakdown & Task List

### Phase 1: Foundation & Boundary Isolation (Completed)
- [x] **ADR & Design Space Document**: Codified 3-layer decoupled pipeline in `docs/architecture-design-space.md`.
- [x] **AST Architecture Linter (`script/check-architecture`)**: Built automated linter integrated into `./script/lint`.
- [x] **Legacy Violation Tracking**: Configured soft-allowlist tracking 2 legacy handler imports (`propfind.py`, `report.py`) while blocking new violations.

### Phase 2: Core Intermediate Representation (IR) Engine (`icaldav/engine/`) (Completed)
- [x] **Create Core Engine Models (`icaldav/engine/models.py`)**:
  - Define `PropfindQuery`, `SyncCollectionQuery`, `CalendarQuery`, `CalendarMultigetQuery`, and `PrincipalSearchQuery` request dataclasses.
  - Define `WebDavMultiStatus`, `WebDavResourceStatus`, and `PropstatBlock` response dataclasses.
- [x] **Create Core WebDAV Engine (`icaldav/engine/properties.py`, `icaldav/engine/reports.py`)**:
  - Implement `evaluate_propfind()`, `evaluate_calendar_query()`, `evaluate_calendar_multiget()`, `evaluate_sync_collection()`, and `evaluate_principal_search()`.
  - Ensure methods operate purely on dataclasses and `CalendarStore`/`PrincipalStore` interfaces.
- [x] **Pure Engine Unit Tests (`tests/engine/`)**:
  - Add domain tests for `CoreWebDavEngine` testing store interactions without HTTP or XML string matching.

### Phase 3: Protocol Decoders & Encoders Refactoring (`icaldav/xml/`) (Completed)
- [x] **Decouple XML Root Tag Inspection**:
  - Parse REPORT requests in `icaldav/xml/report.py`.
  - Parse PROPFIND requests in `icaldav/xml/propfind.py`.
- [x] **Encapsulate XML Response Formatting**:
  - Move XML multi-status element generation entirely into `icaldav/xml/propfind.py` and `icaldav/xml/report.py`.

### Phase 4: Handler Refactoring & Violation Elimination (Completed)
- [x] **Refactor `PropfindHandler` (`icaldav/server/handlers/propfind.py`)**:
  - Remove direct `xml.etree` imports (`import xml.etree.ElementTree as ET`).
  - Route incoming requests through `parse_propfind_request()` -> `engine.evaluate_propfind()` -> `build_propfind_response_xml()`.
- [x] **Refactor `ReportHandler` (`icaldav/server/handlers/report.py`)**:
  - Remove direct `xml.etree` imports (`import xml.etree.ElementTree as ET`).
  - Route incoming requests through `parse_report_root_tag()` + per-report parsers -> `engine.evaluate_*()` -> `build_report_response()` / `build_propfind_response_xml()`.
- [x] **Clear Legacy Allowlist in `script/check-architecture`**:
  - Emptied `KNOWN_LEGACY_XML_HANDLERS` in `script/check-architecture`, enforcing 0 architecture violations across the entire codebase.

### Phase 5: JSCalendar Content Negotiation (Optional Future Work)
- [ ] **CalDAV Content Negotiation (`application/jscalendar+json`)**:
  - Once `ical` provides RFC 8984 models and iCalendar ↔ JSCalendar conversion, add optional CalDAV content negotiation (`CALDAV:supported-calendar-data`, `Accept`, `Content-Type`) without modifying `CoreWebDavEngine` domain logic.
  - *(Note: jCal / RFC 7265 was explicitly dropped in favor of JSCalendar / RFC 8984 in `ical`.)*

---

## 3. Progress Metric

| Phase | Description | Status |
|---|---|---|
| **Phase 1** | Foundation & Boundary Isolation | **100% Complete** |
| **Phase 2** | Core IR Engine (`icaldav/engine/`) | **100% Complete** |
| **Phase 3** | Decoders & Encoders Refactoring (`icaldav/xml/`) | **100% Complete** |
| **Phase 4** | Handler Refactoring & 0 Violations | **100% Complete** |
| **Phase 5** | JSCalendar Content Negotiation (via `ical`) | **0% (Optional, depends on `ical`)** |
