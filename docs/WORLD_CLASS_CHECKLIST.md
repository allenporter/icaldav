# World-Class CalDAV Roadmap Checklist

Prioritized, single-PR checklist for taking `icaldav` from a high-precision protocol engine & verification kernel to a world-class CalDAV server and client library.

Each item is executed via `.agent/skills/pr-loop/SKILL.md` (Deep Review & Plan → Implement → Verification Gate → Hostile Adversarial Review → PR).

## Phase A — Governance, Honesty & Safety Gates
- [x] **1. CI & Packaging Hygiene** (`chore/ci-packaging-hygiene`): Wire `script/check-architecture` and `script/check-rfc-coverage` into `.github/workflows/lint.yaml`, drop `--ignore import-not-found` from `ty`, clean up & expand `.ruff.toml`, add `icaldav/py.typed`, fix `docs/rfcs/status/rfc4918.yaml` over-claims (`MKCOL`/`POST`/collection-`DELETE`), and eliminate unclosed SQLite `ResourceWarning`s.
- [ ] **2. Server Auth Middleware & Fail-Closed ACLs**: Add opt-in HTTP auth middleware (Basic/Bearer) with `401 Unauthorized` + `WWW-Authenticate`, and make `icaldav/server/access.py` fail-closed (evaluate `PrincipalMatchKind.UNAUTHENTICATED` when `user` is `None`).
- [ ] **3. Server DoS & XML Hardening**: Bound recurrence expansion spans and offload `timeline_tz()` CPU work off the asyncio event loop, cap `<D:href>` count in `calendar-multiget`, cap XML nesting depth / reject `<!DOCTYPE>` in `icaldav/xml/codec.py`, and replace production `assert`s in `icaldav/xml/acl.py`.

## Phase B — Real-World Server Interop
- [ ] **4. Collection Lifecycle & Calendar Home Discovery**: Add `list_collections()` and `delete_collection()` to `LocalStore`/`SQLiteStore`, fix `PROPFIND /` `Depth: 1` to enumerate child calendars, add `DELETE /{collection_id}/`, reject `PROPFIND`/`PUT`/`REPORT` on nonexistent collections (`404`/`409`), and support `CALDAV:supported-calendar-component-set` in `MKCALENDAR`.
- [ ] **5. Multi-Segment Routing & HTTP Caching**: Generalize `icaldav/server/router.py` beyond flat `/{collection_id}/{resource_id}`, add `GET` `If-None-Match` (`304 Not Modified`) / `Last-Modified` / `Cache-Control`, fix `DAV:propname` & `allprop+include`, and implement or stop advertising `DAV:expand-property`.
- [ ] **6. SQLite Concurrency & Schema Migrations**: Add `PRAGMA user_version` schema migrations, tombstone retention/pruning, single-transaction check-and-write for `PUT`/`DELETE`/`MOVE`, and eliminate `PROPFIND Depth: 1` 3N+1 queries.

## Phase C — WebDAV Level 2 Locks (Burn Down 34 xfails → 100% RFC Coverage)
- [ ] **7. Lock Storage, XML Codecs, Discovery & Lifecycle (Impl PR 1)**: `locks` table + `SQLiteStore` lock CRUD, `icaldav/engine/lock.py`, `icaldav/xml/lock.py`, `LockHandler` (`LOCK` create/refresh + `UNLOCK`), protected `DAV:supportedlock`/`DAV:lockdiscovery`, `OPTIONS DAV: 1, 2` (burns down 22 xfails in `I-LOCK-001..002`).
- [ ] **8. `If` Header Evaluation & Write-Lock Enforcement (Impl PR 2)**: `icaldav/engine/if_header.py`, write-lock enforcement on `PUT`/`PROPPATCH`/`DELETE`/`COPY`/`MOVE`, atomic `Depth: infinity` `207 Multi-Status` conflicts, `DELETE`/`COPY`/`MOVE` lock cleanup (burns down 12 xfails in `I-LOCK-003..004`).

## Phase D — World-Class CalDAV Client & External Verification
- [ ] **9. Client Sync & XML Fixes**: Fix RFC 6578 deletions in `icaldav/xml/report.py` and `icaldav/client/sync.py`, fix fallback exception handling, stop persisting fake sync tokens, fix `507` pagination, preserve trailing slashes, and fix nested `<D:href>` parsing in `icaldav/xml/propfind.py`.
- [ ] **10. Client Autodiscovery, CRUD & Resilience**: Add RFC 6764/5397/4791 autodiscovery (`/.well-known/caldav` → principal → `calendar-home-set` → `list_calendars()`), add `MKCALENDAR`/`OPTIONS`/`If-None-Match: *`/weak-ETag handling/multiget batching, add typed exception hierarchy + `<D:error>` parsing + timeouts/retries/`429` backoff, and expose clean top-level exports.
- [ ] **11. Client Auth Security Hardening**: Add OAuth `state` CSRF validation, persist refreshed tokens & rotated `refresh_token`s, stop closing caller-owned `ClientSession`, remove cross-host `"default"` credential fallback in `icaldav/client/auth/store.py`, and respect `$XDG_CONFIG_HOME`.
- [ ] **12. External Compliance & Real-World Interop CI**: Wire live Radicale/Baikal integration tests into CI, add `litmus` WebDAV compliance job, and add recorded wire fixtures for Apple Calendar, DAVx⁵, and Thunderbird.
