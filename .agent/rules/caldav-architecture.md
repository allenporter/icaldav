---
trigger: glob
globs: "**/icaldav/**/*.py"
description: Architectural invariants for Python code in icaldav covering layer isolation, fail-closed ACL/auth, ETag/sync-token atomicity, lock/If-header enforcement, XML safety, and single-lock concurrency.
---

# CalDAV/WebDAV Architecture & Correctness Guardrails

Apply these invariants whenever authoring or modifying modules under `icaldav/`.

## 1. Layer Boundaries & Pure Domain Isolation
- **Keep XML out of server handlers**: Modules under `icaldav/server/handlers/` MUST NOT import `xml.etree` directly; route XML parsing and serialization through `icaldav/xml/` and domain evaluation through `icaldav/engine/`.
- **Keep the 3-layer DAG acyclic (`server` → `xml` → `engine` → `store`)**: Modules under `icaldav/engine/` MUST NOT import `aiohttp`, `xml`, `icaldav.xml`, or `icaldav.server`; shared protocol constants/tags belong in the zero-dependency vocabulary modules (`icaldav/webdav/protocol.py` for WebDAV/HTTP, `icaldav/protocol.py` for CalDAV/iCalendar), and XML-encoded property payloads should be decoded at the `icaldav/xml/` boundary.
- **Type closed-set RFC tokens with `StrEnum`s**: Use `StrEnum`s from `icaldav/webdav/protocol.py` / `icaldav/protocol.py` instead of inline wire string literals, and narrow closed-set function/dataclass parameters (`Depth`, `LockScope`, `LockType`, `SyncLevel`, `CalDavError`, `HttpMethod`) so `ty` rejects bare strings. Keep `str` at open/untrusted wire boundaries (raw parsers, extensible cross-layer error helpers, `X-*` extensions) and keep single-module details (e.g., OAuth form keys) local. Annotate `dict[str, str]` when constructing header dicts with `HttpHeader` keys passed to `Mapping[str, str]`.
- **Keep HTTP, XML, and server code out of storage**: Modules under `icaldav/store/` MUST NOT import `aiohttp`, `xml`, `icaldav.xml`, or `icaldav.server`.
- **Keep `icaldav/xml/` focused on wire codecs**: Avoid embedding client-side URL/origin or sync policy inside `icaldav/xml/`; reuse shared URL/origin helpers rather than duplicating validation across layers.
- **Prevent monolith accretion and handler duplication**: Keep handlers thin adapters (like `PropfindHandler`). When adding a new method, report, or evaluator to a module already over ~600 lines—or when a flow mirrors an existing handler branch—extract a cohesive helper or submodule rather than duplicating routing trees or appending to a monolith.
- **Keep `__init__.py` minimal and explicit with `__all__`**: Keep `icaldav/__init__.py` minimal, keep layer packages (`client`, `server`, `store`) to a tight facade of primary entry points plus public submodules (omitting internal implementation modules so `pdoc` documents only the public surface, and never re-exporting full exception hierarchies or auth catalogs up into a parent layer), and use explicit `__all__` on public modules and cohesive leaf packages (`auth`, `exceptions`) to separate public API from private helpers.
- **Return one cohesive type**: Raise `DavHttpError` on HTTP/WebDAV error paths rather than returning `Result | web.Response` unions or smuggling error state through sentinel fields.

## 2. Fail-Closed Auth & ACL Evaluation (RFC 3744)
- **Fail closed on missing or invalid identity**: Default to deny when authentication, principal lookup, or ACL decoding fails; never fall back to anonymous or owner privileges.
- **Preserve strict ACE evaluation order**: Evaluate ACEs in document order (first matching grant/deny wins per privilege), honoring `<DAV:invert>` and aggregate privilege expansion.
- **Keep authenticated-unregistered callers distinct**: Never grant owner privileges to an authenticated user absent from the principal store, and avoid leaking private collection or resource existence across 403/404 responses.

## 3. ETag, Precondition & Sync-Token Atomicity (RFC 4791, RFC 6578, RFC 9110)
- **Apply RFC 9110 ETag comparison rules strictly**: `If-Match` MUST use strong comparison (rejecting weak `W/...` and malformed tags), while `If-None-Match` uses weak comparison; always emit quoted ETags on the wire.
- **Keep mutations, dead properties, tombstones, and sync tokens atomic**: Resource writes, deletes, dead-property cleanup, tombstone recording, and sync-token increments must commit in one store transaction so failures never leave orphaned dead properties or stale tokens.
- **Never silently fall back on invalid sync tokens**: Distinguish initial sync (empty token) from incremental sync (including token `"0"`), and reject unknown or pruned tokens with `403 <DAV:valid-sync-token/>`.

## 4. WebDAV Locks & `If` Header Enforcement (RFC 4918)
- **Enforce locks on every mutating method**: Check both direct locks and ancestor `Depth: infinity` locks across `PUT`, `DELETE`, `PROPPATCH`, `COPY`, `MOVE`, `MKCOL`, `MKCALENDAR`, `ACL`, and `LOCK` conflicts/refreshes.
- **Validate token ownership and `If` semantics**: Require submitted lock tokens to satisfy creator identity as well as token match; evaluate `If` headers with AND inside each condition list and OR across lists/clauses using strong ETag comparison.
- **Bound and validate lock headers**: Clamp `Timeout` headers to `MAX_LOCK_TIMEOUT_SECONDS` and reject duplicate or syntactically invalid `If` and `Lock-Token` headers with `400`.

## 5. XML Safety, Clark Notation & Resource Bounds
- **Route all XML parsing through `icaldav/webdav/xml/codec.py`**: Never call `xml.etree.ElementTree.fromstring` directly on untrusted input; `parse_xml` / `parse_root_tag` enforce expat DTD/entity/XXE rejection, forbid `}` in namespace URIs, and cap nesting at `MAX_XML_DEPTH`.
- **Match protocol tags in Clark notation**: Match XML elements by qualified `{namespace}local` tags rather than stripping namespaces on protocol- or security-sensitive elements.
- **Bound untrusted input work**: Enforce streaming body-size limits, `calendar-multiget` href caps, and recurrence expansion bounds.

## 6. Single-Lock Concurrency & Idiomatic Simplicity
- **Prefer a single `asyncio.Lock`**: Avoid multi-phase lock state machines, and never hold an async lock across external network I/O.
- **Reuse platform primitives**: Prefer `aiohttp`, `ical`, and stdlib helpers over hand-rolled HTTP, auth, or recurrence parsers, and fix root causes rather than adding `# type: ignore` or `# noqa` suppressions.
