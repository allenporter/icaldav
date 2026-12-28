# Project Principles

Six design trade-offs guide `icaldav`'s public API, protocol behavior, architecture, and scope. For how these rules are enforced mechanically in CI, see [Architecture](../ARCHITECTURE.md), [Contributor Rules](../AGENTS.md), and [Spec Verification](../tests/spec/README.md).

## High-Level Defaults With Low-Level Escape Hatches

Keep the common case concise, typed, and hard to misuse while keeping protocol primitives accessible. High-level entry points (`CalDavCalendar`, `discover_calendars`, `create_app`, `SQLiteSyncCache`) handle discovery, sync fallbacks, strong ETags, and store cleanup automatically. Callers who need raw `.ics` control or custom WebDAV wiring can drop down directly to `CalDavClient`, `CalDavRouter`, `WebDavClient`, and `WebDavRouter`. Public APIs return typed `ical` models and `StrEnum` wire tokens rather than raw XML or unparsed strings.

## Strict Server, Tolerant Client

Ground protocol behavior in verbatim RFC text (RFC 4791, 4918, 3744, 6578, 5397, 6764, 7809) rather than folklore. When standards and real-world servers diverge, the server and client follow different rules:

| Side | Rule |
| :--- | :--- |
| Server (`CalDavRouter`, `WebDavRouter`) | Emit and enforce verbatim RFC `MUST`/`SHALL` requirements. Never relax server correctness to mirror a broken client or server. |
| Client (`CalDavClient`, `CalDavSyncManager`) | Absorb documented provider quirks at the edges through explicit fallbacks (RFC 6578 to ETag diff, combined or missing `WWW-Authenticate` headers, weak-ETag resolution, redirect chains) without silently losing or corrupting data. |

Model RFC-permitted choices (`SHOULD`/`MAY`) explicitly as policy modes, treat `ical` as the single source of truth for RFC 5545 validity, and prove compliance externally (`litmus`, `CalDAVTester`, `caldav-server-tester`, live Radicale and Baïkal interop) without masking wire bugs in tests.

## Local-First Predictability for Synced Clients

Real-world CalDAV servers disagree widely on server-side `calendar-query` filtering and recurrence expansion. For synced clients, `icaldav` spends modest local SQLite storage to pull raw `.ics` incrementally into a `SyncCache` and evaluates timelines locally via `ical`. Single malformed `.ics` items surface in `SyncResult.errors` so they never abort valid items or stall sync-token progress.

Callers who want stateless live requests can omit `store` on `CalDavCalendar`, and `CalDavRouter` implements spec-compliant `calendar-query` and `free-busy-query` on the server side.

## Embeddable by Design, Minimal by Scope

`icaldav` fits inside a host Python application's framework, authentication, and storage layer. Mount it under any `base_path` in `aiohttp` or ASGI 3.0 applications, supply custom `CalendarStore` or `PrincipalStore` implementations decoupled from HTTP, and subscribe to post-commit `MutationObserver` hooks so the host app owns its domain state.

Keep runtime dependencies lean (`aiohttp`, `aiosqlite`, `ical`, plus optional `dnspython`), require a concrete caller before adding new store backends or abstractions, and stay async-native on Python 3.12+.

| Explicit Non-Goal | Boundary |
| :--- | :--- |
| Turnkey groupware | No web UI, user-management admin panel, or built-in TLS termination (delegate TLS to reverse proxies or host servers). |
| Synchronous wrapper API | Async-native only; no blocking compatibility layer. |
| Scheduling or iCalendar parsing | RFC 6638 scheduling/iTIP is out of scope, and RFC 5545 parsing/recurrence evaluation belongs in `ical`. |

## Safe, Bounded Defaults

Refuse unsafe configurations at startup, surface concurrent edit conflicts loudly, and cap untrusted work by default:

| Area | Default Behavior |
| :--- | :--- |
| Security | Require explicit `auth` or `default_user` on ACL-backed servers at startup, deny unknown authenticated principals (`403`), enforce TLS for HTTP Basic Auth, strip `Authorization` on cross-origin redirects, and route XML parsing through a single hardened codec entry point. |
| Concurrency | Enforce strong `If-Match` ETags on client writes and raise `CalDavPreconditionError` on HTTP `412` rather than silently overwriting edits from another client. |
| Resource bounds | Cap resource sizes, XML payloads, multiget href counts, free-busy recurrence expansions, request timeouts, redirect hops, and tombstone retention, and stream arbitrary WebDAV bodies. |

## Mechanically Enforced Boundaries and Narrow Public Contracts

Enforce architectural boundaries in CI instead of relying on tribal knowledge. Keep layers acyclic (`protocol` -> `store` -> `engine` -> `xml` -> `server`/`client`) and keep `icaldav.webdav` free of any `ical` dependency so WebDAV stays independently reusable and testable.

Only symbols exported in package `__all__` lists are public API; internal modules may change freely. Pre-1.0, fix flawed abstractions directly rather than layering compatibility shims.
