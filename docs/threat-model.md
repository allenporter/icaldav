# `icaldav` Threat Model

This document defines the security boundaries, assets, threat actors, STRIDE threat surfaces, enforced invariants, and deployment assumptions for `icaldav`. It covers both the embeddable server (`WebDavRouter`, `CalDavRouter`, `icaldav serve`) and the async client (`WebDavClient`, `CalDavClient`, `CalDavSyncManager`, discovery, CLI).

For the July 2026 OAuth 2.0 PKCE, callback state, and `AuthStore` review, see [security-review.md](security-review.md). For layer boundaries and module layout, see [ARCHITECTURE.md](../ARCHITECTURE.md).

## 1. Scope, Assets, and Threat Actors

`icaldav` separates generic WebDAV (`icaldav/webdav/`) from CalDAV (`icaldav/`). `CalDavRouter` composes `WebDavRouter`, and `CalDavClient` builds on `WebDavTransport` and `WebDavClient`. Each section below separates **WebDAV Base** behavior (which applies to every WebDAV or CalDAV user) from the **CalDAV Delta** (additional surface introduced by CalDAV).

### Assets

| ID | Asset | Side | Security Properties |
| :--- | :--- | :--- | :--- |
| **A1** | WebDAV resources, iCalendar (`.ics`) payloads, and dead properties | Server | Confidentiality, Integrity |
| **A2** | Principals, group memberships, RFC 3744 ACLs (`DAV:acl`), and RFC 4918 lock tokens | Server | Confidentiality (existence and membership), Integrity |
| **A3** | RFC 6578 sync tokens, change logs, and tombstones | Server | Confidentiality (deleted or changed hrefs), Integrity |
| **A4** | Server CPU, event loop, memory, disk/file descriptors, and SQLite database files | Server | Availability |
| **A5** | Client credentials (Basic passwords, Bearer/OAuth access and refresh tokens, `client_secret`, `~/.config/icaldav/auth.json`) | Client | Confidentiality, Integrity |
| **A6** | Client host network reachability, local `SQLiteSyncCache`, and temp files | Client | Confidentiality (SSRF into internal services), Integrity, Availability |

### Threat Actors

| ID | Actor | Capabilities |
| :--- | :--- | :--- |
| **T1** | Unauthenticated remote caller | Reaches HTTP endpoints (`/.well-known/caldav`, anonymous routes when `allow_anonymous=True`, or pre-auth middleware paths) with arbitrary headers and bodies. |
| **T2** | Authenticated non-privileged principal | Holds valid Basic or Bearer credentials, with no ACL grants on other tenants' collections or resources. |
| **T3** | Delegated or group principal | Holds partial privileges (for example `DAV:read` or `CALDAV:read-free-busy` without `DAV:write` or `DAV:write-acl`), or owns locks on shared collections. |
| **T4** | Malicious remote server, DNS resolver, or network MITM | Controls DNS SRV/TXT records, HTTP redirects, `WWW-Authenticate` challenges, XML or `.ics` response bodies, and OAuth endpoints contacted by the client. |
| **T5** | Co-resident local user or process | Non-root user on the same host as the `icaldav` CLI, `auth.json`, SQLite DB/WAL/SHM files, or `StagedUpload` temp files. |
| **T6** | Indirect data-plane author | External sender of `.ics` calendar invites or imports later uploaded by a trusted user or synced by `CalDavSyncManager`. |

---

## 2. Part I — Shared Wire and Codec Core (`TB-CORE`)

**Boundary:** Untrusted wire bytes (URI paths, HTTP headers, XML request/response bodies, `.ics` calendar payloads) entering `icaldav/webdav/protocol.py`, `icaldav/webdav/xml/`, `icaldav/xml/`, and `icaldav/engine/`.

### Attack Surface

- **WebDAV Base**
  - Single-decoded URI path canonicalization (`decode_wire_path_segments`, `is_valid_path_segment`, `normalize_path`).
  - Expat XML parsing (`_create_safe_expat_parser` in `icaldav/webdav/xml/codec.py`) used by both server request parsers and client response parsers.
  - Dead-property XML Infoset serialization using `XML_INFOSET_PREFIX` (`"\x00xml:"`) to distinguish serialized XML fragments from plain-text property values.
  - HTTP `Range` / `If-Range` parsing (`icaldav/webdav/engine/range.py`) and ETag/date conditional header evaluation.
- **CalDAV Delta**
  - `ical` library parsing and validation of untrusted `.ics` payloads (`VEVENT`, `VTODO`, `VJOURNAL`, `VFREEBUSY`, `VTIMEZONE`, `VALARM`) in `icaldav/engine/validation.py` and `icaldav/engine/calendar_data.py`.
  - Recurrence (`RRULE`, `RDATE`, `EXDATE`) expansion, `<CALDAV:expand>`, `<CALDAV:limit-recurrence-set>`, time-range/text-match filtering, and `VALARM` evaluation in `icaldav/engine/`.

### Enforced Invariants

| Invariant | Enforcement Point |
| :--- | :--- |
| Expat rejects DTDs, entity declarations, parameter entities, external entities, and undeclared entities | `_create_safe_expat_parser()` in `icaldav/webdav/xml/codec.py` |
| XML element nesting depth is bounded at `MAX_XML_DEPTH = 64` | `icaldav/webdav/xml/codec.py` |
| Direct-child element counts (depth 2) are bounded when callers specify limits (for example `DEFAULT_MAX_MULTIGET_HREFS = 1000`) | `_check_direct_child_limit()` in `icaldav/webdav/xml/codec.py`, `icaldav/xml/report.py` |
| Wire paths are validated and single-decoded once, rejecting dot-segments, NUL/control characters, and encoded slashes | `decode_wire_path_segments()` in `icaldav/webdav/protocol.py` |
| Free-busy recurrence expansion is capped at `MAX_FREE_BUSY_INSTANCES = 50_000` | `icaldav/engine/freebusy.py`, `CalDavRouter(..., max_free_busy_instances=...)` |

### STRIDE Threats (`TB-CORE`)

| Category | Layer | Threat Scenario |
| :--- | :--- | :--- |
| **Tampering** | WebDAV | Injecting a literal `\x00xml:` prefix via `PROPPATCH`, `MKCOL`, or `MKCALENDAR` to smuggle raw XML into `PROPFIND` responses. |
| **Tampering** | CalDAV | Bypassing iCalendar validation or UID/component constraints on `PUT`, `COPY`, or `MOVE`. |
| **Info Disclosure** | WebDAV | Path traversal or double-decoding (`%252F`, `%252e%252e`, backslashes, trailing-slash confusion) crossing collection boundaries. |
| **Denial of Service** | WebDAV | XML bombs that stay within `MAX_XML_DEPTH = 64`: unbounded siblings at depth >= 3, huge attribute lists, namespace blowup, or oversized text nodes. |
| **Denial of Service** | CalDAV | Synchronous `ical` parsing or recurrence expansion (`FREQ=SECONDLY`, large `COUNT`, dense `RDATE`/`VTIMEZONE`/`VALARM`) blocking the `asyncio` event loop or exhausting CPU/memory on server or client. |

---

## 3. Part II — Server (`WebDavRouter`, `CalDavRouter`, `icaldav serve`)

`WebDavRouter` and `CalDavRouter` are embeddable `aiohttp` routers intended for both single-user (`default_user` or `icaldav serve`) and multi-tenant deployments behind a TLS-terminating reverse proxy.

### `TB-S1`: HTTP Ingress, Reverse Proxy, and Auth Middleware

**Boundary:** Untrusted HTTP requests and reverse-proxy headers entering `create_error_middleware`, `create_auth_middleware` / `create_default_user_middleware`, `create_path_validation_middleware`, and CalDAV path middleware.

- **WebDAV Base**
  - `HttpAuthConfig` (`basic_verifier`, `bearer_verifier`, `allow_anonymous`, `exempt_paths`), `dict_basic_verifier`, and `dict_bearer_verifier` (`icaldav/webdav/server/auth.py`).
  - Pre-auth body inspection in `_requires_auth_for_anonymous_propfind()` when `allow_anonymous=True` (RFC 6764 §7).
  - `same_origin()` and `validate_same_origin_url()` (`icaldav/webdav/server/http.py`) checking `Destination`, `ACL`, and `If` tagged-list URIs against `request.url` (`scheme`, `host`, `port`).
  - Request body and upload bounding: `client_max_size` (`DEFAULT_MAX_RESOURCE_SIZE = 10 MiB`), `max_resource_size`, and `StagedUpload` temp-file streaming (`icaldav/webdav/server/http.py`, `handlers/resource.py`).
  - `OPTIONS *` bypassing normal path-segment decoding.
  - Embedder hooks: `WebDavPolicy` (`allow_propfind_infinity`, `wrap_put_stream`, `check_*`, `get_response_headers`), `WebDavExtensions`, custom verifiers, and open mode (`acl_store=None, auth=None, default_user=None`).
- **CalDAV Delta**
  - `/.well-known/caldav` discovery handler (`icaldav/server/handlers/discovery.py`) and default `exempt_paths` in `icaldav/server/auth.py`.
  - CalDAV collection segment validation (`is_valid_collection_segment` in `icaldav/server/http.py`).
  - `icaldav serve` CLI (`icaldav/cli/serve.py`): `--host` (default `127.0.0.1`), dev-mode default user when `--user` is omitted, `--password` vs `ICALDAV_PASSWORD`, and `--store memory` (default) vs `--store sqlite --db <path>`.

### `TB-S2`: Authorization, Locks, Reports, and Concurrency

**Boundary:** Authenticated identity (`USER_REQUEST_KEY`) entering RFC 3744 ACL evaluation, RFC 4918 lock and `If` header evaluation, REPORT engines, and `write_lock` critical sections.

- **WebDAV Base**
  - Fail-closed RFC 3744 ACL enforcement (`icaldav/webdav/engine/acl.py`, `server/access.py`), including `DAV:acl`, `DAV:protected`, `DAV:inherited`, `DAV:invert`, `DAV:self`, `DAV:property`, and transitive group membership resolution.
  - `ACL` write method (`handlers/acl.py`) mutating `DAV:acl` and normalizing submitted principal hrefs.
  - 403 vs 404 existence-oracle suppression across all HTTP methods (`GET`, `HEAD`, `PUT`, `DELETE`, `MKCOL`, `PROPFIND`, `PROPPATCH`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`, `ACL`, `REPORT`), `If` tagged-list URIs, and `Destination` paths.
  - `LOCK` / `UNLOCK` (`handlers/lock.py`, `engine/lock.py`, `engine/if_header.py`): unmapped-URL lock creation, `Depth: infinity` locks, lock ownership, refresh, and `DAV:unlock`.
  - `COPY` / `MOVE` (`copymove_ops.py`, `handlers/collection.py`, `handlers/resource.py`): recursive copy/move privileges, `Overwrite`, and sidecar propagation (ACL reset on `COPY`, ACL preservation on `MOVE`, lock cleanup).
  - `PROPPATCH` dead-property persistence (`handlers/proppatch.py`).
  - REPORTs: `sync-collection`, `expand-property`, `principal-property-search`, `principal-match`, `acl-principal-prop-set`, and `principal-search-property-set`.
  - `write_lock` (`asyncio.Lock` on `WebDavContext`) serializing state-mutating operations and re-verifying preconditions.
- **CalDAV Delta**
  - `MKCALENDAR` (`icaldav/server/handlers/collection.py`) and `PROPPATCH` live-property updates (`CALDAV:supported-calendar-component-set`, `CALDAV:calendar-timezone`).
  - CalDAV REPORTs (`icaldav/server/handlers/report.py`, `freebusy.py`): `calendar-multiget` (`max_multiget_hrefs`), `calendar-query`, and `free-busy-query` (`CALDAV:read-free-busy`, `max_free_busy_instances`).

### `TB-S3`: Storage Backends and Sidecars

**Boundary:** Canonicalized DAV paths and domain objects crossing into `WebDavStore`, `CalendarStore`, `PrincipalStore`, and sidecars (`PropertyStore`, `LockStore`, `AclStore`, `SyncStore`).

- **WebDAV Base**
  - `SQLiteBase` connection pool and `ContextVar` transaction scoping (`icaldav/webdav/store/sqlite_base.py`), `PRAGMA foreign_keys = ON`, and `DESCENDANT_OR_SELF_SQL` prefix matching.
  - Sidecar tables (`properties`, `acls`, `locks`, `sync_changes`) and transactional coordination across mutations and `COPY`/`MOVE` transfers (`icaldav/webdav/store/sqlite_sidecars.py`, `sqlite_locks.py`, `sqlite_sync_sidecar.py`).
  - `MemoryStore` and `memory_sidecars.py` (default backend for `icaldav serve`, with no global storage quota).
  - SQLite `.db`, `-wal`, and `-shm` file creation permissions on multi-user hosts.
- **CalDAV Delta**
  - `SQLiteStore`, `sqlite_transfers.py`, `sqlite_sync.py`, `SQLitePrincipalStore` (`principal_alternate_uris`, `principal_group_members`), and `schema.sql`.

### Server Enforced Invariants

| Invariant | Enforcement Point |
| :--- | :--- |
| Router refuses to start if `acl_store` is configured without `auth` or `default_user` (or without `principal_store`) | `WebDavRouter.__init__()` in `icaldav/webdav/server/router.py` |
| `dict_basic_verifier` and `dict_bearer_verifier` compare SHA-256 digests with `hmac.compare_digest` | `icaldav/webdav/server/auth.py` |
| Multiple `Authorization` headers or malformed Basic/Bearer headers are rejected with `401` | `create_auth_middleware()` in `icaldav/webdav/server/auth.py` |
| `request.raw_path` is validated and single-decoded once in middleware before handlers run | `create_path_validation_middleware()` in `icaldav/webdav/server/http.py` |
| `Destination`, `ACL`, and `If` tagged-list URIs must match the request origin (`scheme`, `host`, `port`) | `validate_same_origin_url()`, `same_origin()` in `icaldav/webdav/server/http.py` |
| Uploads are bounded by `client_max_size` and `max_resource_size` (default `10 MiB`) and staged outside `write_lock` | `StagedUpload` in `icaldav/webdav/server/http.py`, `handlers/resource.py` |
| Mutations serialize on `WebDavContext.write_lock` and re-check ACLs, ETags, and locks inside the critical section | `WebDavContext.write_lock` across `handlers/*.py` |

### STRIDE Threats (Server)

| Category | Boundary / Layer | Threat Scenario |
| :--- | :--- | :--- |
| **Spoofing** | `TB-S1` / WebDAV | Auth bypass via `exempt_paths` matching `request.path` differently from single-decoded `request.raw_path`; timing side-channels on username lookup; `Host` header spoofing breaking `same_origin()`. |
| **Spoofing** | `TB-S1` / CalDAV | Abusing `/.well-known/caldav` auth exemption or open dev-mode (`icaldav serve` without `--user`). |
| **Tampering** | `TB-S2` / WebDAV | Modifying `DAV:protected` ACEs or `DAV:owner`; principal href normalization mismatch in `ACL`; bypassing `If` header or lock ownership; `write_lock` TOCTOU races; `COPY`/`MOVE` leaving orphaned ACLs or locks. |
| **Tampering** | `TB-S3` / WebDAV & CalDAV | SQL injection via unparameterized SQL; prefix-query boundary bugs in `DESCENDANT_OR_SELF_SQL`; partial sidecar updates on error or task cancellation. |
| **Repudiation** | `TB-S1`–`TB-S2` / WebDAV | Lack of structured audit logging for failed auth, `ACL` changes, and lock overrides (delegated to embedder middleware/logging). |
| **Info Disclosure** | `TB-S2` / WebDAV | 403 vs 404 existence oracles across methods, `If` tagged-lists, `Destination`, `LOCK`/`UNLOCK`, `expand-property`, or `principal-*` REPORTs; unauthorized `DAV:read-acl` or principal enumeration. |
| **Info Disclosure** | `TB-S2` / CalDAV | Leaking event summaries or metadata via `free-busy-query`, `calendar-multiget`, or `calendar-query` without `DAV:read` or `CALDAV:read-free-busy`. |
| **Info Disclosure** | `TB-S3` / WebDAV & CalDAV | Default-umask SQLite `.db`/`-wal`/`-shm` files or `StagedUpload` temp files readable by T5 local users; `--password` exposed in process `argv` (`/proc/<pid>/cmdline`). |
| **Denial of Service** | `TB-S1`–`TB-S3` / WebDAV | Pre-auth `PROPFIND` body reads when `allow_anonymous=True`; `StagedUpload` temp-file/FD leaks on client disconnect or cancellation; holding `write_lock` across slow operations; `expand-property` or group-graph cycles; unbounded dead properties, `sync_changes`, expired locks, or `MemoryStore` OOM. |
| **Denial of Service** | `TB-S2` / CalDAV | `calendar-multiget` duplicate-href or response-size amplification; `calendar-query` / `free-busy-query` RRULE CPU/memory spikes; unmapped `LOCK` creating junk resources. |
| **Elevation of Privilege** | `TB-S2` / WebDAV & CalDAV | Fail-open ACL path on any method or REPORT; `DAV:invert` / `DAV:self` / `DAV:property` evaluation bug; `COPY` inheriting permissive ACLs; `MKCALENDAR` or CalDAV REPORTs skipping WebDAV ACL/lock checks. |

---

## 4. Part III — Client and CLI (`WebDavClient`, `CalDavClient`, Discovery, Auth)

On the client side, the adversary model reverses: the remote server, DNS resolver, or network path (**T4**) and co-resident local users (**T5**) are untrusted.

### `TB-C1`: Untrusted Network, DNS, and Remote Server

**Boundary:** Outbound requests and inbound responses across `WebDavTransport`, `AuthNegotiator` / `probe_auth()`, `WebDavClient`, `CalDavClient`, `CalDavSyncManager`, `discovery.py`, `srv.py`, and `oauth/session.py`.

- **WebDAV Base**
  - `WebDavTransport` (`icaldav/webdav/client/transport.py`): TLS verification, timeout (`DEFAULT_HTTP_TIMEOUT = 30.0s`), redirect handling, `DEFAULT_MAX_XML_RESPONSE_BYTES = 32 MiB`, `_MAX_ERROR_BODY_BYTES = 64 KiB`, `RetryPolicy`, and `Retry-After` parsing.
  - `probe_auth()` and `AuthNegotiator` (`icaldav/webdav/client/auth/negotiator.py`): `WWW-Authenticate` parsing, redirect handling, and OIDC issuer discovery.
  - `paginate_sync_collection` (`icaldav/webdav/client/sync.py`, `MAX_SYNC_PAGES = 10_000`) and `icaldav/webdav/client/lock.py`.
- **CalDAV Delta**
  - RFC 6764 DNS SRV/TXT autodiscovery (`icaldav/client/srv.py`): `_caldavs._tcp` vs `_caldav._tcp` scheme selection, SRV target/port validation, and TXT `path` parsing.
  - HTTP CalDAV autodiscovery (`icaldav/client/discovery.py`): `_MAX_REDIRECTS = 10`, sticky HTTPS enforcement, same-origin `auth_allowed` tracking, and server-returned `DAV:current-user-principal` / `CALDAV:calendar-home-set` hrefs.
  - `CalDavSyncManager` (`icaldav/client/sync.py`): RFC 6578 `sync-collection` + ETag-diff fallback, writing remote `.ics` payloads into `SQLiteSyncCache` and parsing them locally with `ical`.

### `TB-C2`: Local Host, CLI, and OAuth Loopback

**Boundary:** Local filesystem, process environment, and loopback listener used by `AuthStore`, `SQLiteSyncCache`, OAuth callback server, and `icaldav` CLI commands.

- **WebDAV Base**
  - `AuthStore` (`icaldav/webdav/client/auth/store.py`): `~/.config/icaldav/auth.json` (or `XDG_CONFIG_HOME`), `0o600` atomic file creation, parent directory permissions, origin/host matching (`_same_origin`, `_host_key`, default profile fallback), and symlink/TOCTOU handling.
  - `SQLiteSyncCache` (`icaldav/store/cache.py`): inherits `SQLiteBase` (local `.db`/`-wal`/`-shm` file permissions).
  - CLI (`icaldav/cli/auth.py`, `cli/client.py`): secret flags (`--password`, `--token`, `--client-secret`), `ICALDAV_*` environment variables, and local file reads (`icaldav client put`).
- **CalDAV Delta**
  - OAuth 2.0 PKCE (`S256`), `state` verification (`secrets.compare_digest`), localhost-only callback listener (`timeout=300`), endpoint HTTPS enforcement (`validate_oauth_endpoint`), and `webbrowser.open()` in `icaldav auth oauth` (see [security-review.md](security-review.md)).

### Client Enforced Invariants

| Invariant | Enforcement Point |
| :--- | :--- |
| XML responses are size-bounded by `DEFAULT_MAX_XML_RESPONSE_BYTES` (`32 MiB`) and error bodies by `64 KiB` | `WebDavTransport` in `icaldav/webdav/client/transport.py` |
| HTTP discovery caps redirects at `_MAX_REDIRECTS = 10`, enforces sticky HTTPS, and drops auth on cross-origin hops | `_DiscoveryState.advance()` in `icaldav/client/discovery.py` |
| DNS lookups append a trailing root dot to prevent OS search-domain suffix spoofing | `_DnspythonResolver._resolve()` in `icaldav/client/srv.py` |
| `AuthStore` writes `auth.json` atomically with `0o600` owner-only permissions | `icaldav/webdav/client/auth/store.py` |
| OAuth endpoints require `https://` (or exact loopback `http://`), disable redirects, enforce PKCE `S256`, and verify `state` in constant time | `icaldav/client/auth/oauth/config.py`, `session.py` ([security-review.md](security-review.md)) |

### STRIDE Threats (Client and CLI)

| Category | Boundary / Layer | Threat Scenario |
| :--- | :--- | :--- |
| **Spoofing** | `TB-C1` / CalDAV | Spoofed DNS SRV/TXT records steering discovery to attacker hosts or downgrading `_caldavs._tcp` to plaintext `_caldav._tcp`. |
| **Tampering** | `TB-C1` / WebDAV & CalDAV | Malicious server returning cross-collection `<DAV:href>`s to poison `SQLiteSyncCache`; HTTPS-to-HTTP downgrade on `WebDavTransport` or `probe_auth()` redirects. |
| **Tampering** | `TB-C2` / WebDAV | Symlink or TOCTOU tampering on `auth.json` or `XDG_CONFIG_HOME` in shared environments. |
| **Info Disclosure** | `TB-C1` / WebDAV & CalDAV | Cross-origin `Authorization` header leakage on HTTP redirects (`WebDavTransport`, `probe_auth()`); `AuthStore` origin/port mismatch sending credentials to the wrong service; secrets leaked in logs, exceptions, or `repr()`; server/DNS-driven SSRF when embedded in server-side apps. |
| **Info Disclosure** | `TB-C2` / WebDAV & CalDAV | Plaintext secrets in `auth.json`, CLI `--password`/`--token`/`--client-secret` visible in `/proc/<pid>/cmdline`, or default-umask `SQLiteSyncCache` files readable by T5 local users. |
| **Denial of Service** | `TB-C1` / WebDAV & CalDAV | Unbounded non-XML `GET` / `.ics` / OAuth JSON response bodies; `paginate_sync_collection` looping up to `10_000` pages; `RetryPolicy` / `401` retry loops; malicious synced `.ics` triggering local `ical` CPU/memory spikes. |
| **Elevation of Privilege** | `TB-C2` / CalDAV | `webbrowser.open()` invoked on a hostile or non-HTTP(S) URL during `icaldav auth oauth`. |

---

## 5. Deployment, Reverse-Proxy, and Embedder Assumptions

`icaldav` enforces protocol and storage invariants inside the library, and delegates the following controls to operators and host applications.

| Area | Responsibility of Embedder / Operator | Why It Matters |
| :--- | :--- | :--- |
| **TLS termination** | Terminate TLS in a reverse proxy (or `aiohttp` SSL context) in front of `WebDavRouter` / `CalDavRouter`. | HTTP Basic and Bearer credentials travel in cleartext without TLS. |
| **Reverse-proxy `Host` and scheme** | Validate and normalize `Host`, strip untrusted `X-Forwarded-*` headers, and ensure `request.url` matches the client-visible scheme/host/port. | `same_origin()` validates `Destination`, `ACL`, and `If` tagged-list URIs against `request.url`; scheme or host mismatch breaks same-origin checks or allows redirect poisoning. |
| **Root (`/`) mounting** | Mount `WebDavRouter` and `CalDavRouter` at `/` (no `base_path` prefix rewriting). | `/principals/`, `/.well-known/caldav`, ACL paths, lock roots, and `<DAV:href>` values are root-anchored; stripping a prefix without rewriting `Destination` and XML hrefs causes ACL/lock path mismatches. |
| **Single-process concurrency** | Run one worker process per `SQLiteStore` or `MemoryStore` instance. | `WebDavContext.write_lock` is an in-process `asyncio.Lock`; multi-worker processes do not share `write_lock` or `MemoryStore` state and can race across SQLite sidecars. |
| **Rate limiting and slow-client timeouts** | Enforce IP/user rate limits, concurrent connection caps, and request-body read timeouts at the reverse proxy or host `aiohttp` server. | `icaldav` enforces per-request size/XML/query bounds, not connection-level flood protection. |
| **Custom hooks and verifiers** | Keep custom `BasicVerifier`/`BearerVerifier` callbacks constant-time and non-blocking; never populate `USER_REQUEST_KEY` from untrusted client headers; enforce fail-closed logic in custom `WebDavPolicy` / `WebDavExtensions`. | `icaldav` trusts the identity placed in `USER_REQUEST_KEY` and delegates policy hooks directly to embedder callbacks. |
| **Server-side client SSRF egress** | When embedding `CalDavClient`, `WebDavClient`, or discovery helpers inside a server-side service fetching untrusted URLs, enforce outbound IP/egress filtering (blocking loopback, RFC 1918, and link-local/metadata IPs) at the network or `aiohttp` connector layer. | Loopback and LAN targets are legitimate for CLI/desktop clients; DNS SRV, HTTP redirects, `probe_auth()`, and server-returned `<DAV:href>`s can all drive subsequent outbound requests beyond the initial URL. |
| **At-rest secrets and DB permissions** | Use `ICALDAV_PASSWORD` / `ICALDAV_TOKEN` env vars instead of CLI flags; set a restrictive `umask` (for example `0077`) for SQLite DB/WAL/SHM files; use an OS keyring instead of plaintext `auth.json` in desktop or multi-tenant apps. | CLI arguments appear in process listings, and SQLite creates `.db`/`-wal`/`-shm` files using the process `umask`. |
| **Open / dev-mode servers** | Never expose `icaldav serve` without `--user` or a router with `acl_store=None, auth=None, default_user=None` on an untrusted network; prefer `SQLiteStore` over `MemoryStore` for persistent workloads. | Open mode grants unauthenticated read/write access, and `MemoryStore` has no total-memory quota. |

---

## 6. Security Audit Surfaces

Security reviews of the codebase map directly onto five audit surfaces covering the trust boundaries above:

| Surface | Boundaries | Primary Modules |
| :--- | :--- | :--- |
| **A1 — HTTP Ingress, Auth & Uploads** | `TB-S1` | `webdav/server/{router,auth,http}.py`, `server/{router,auth,http}.py`, `webdav/server/handlers/{resource,options}.py`, `server/handlers/discovery.py`, `cli/serve.py` |
| **A2 — XML & iCalendar Codecs / Engines** | `TB-CORE`, `TB-S2` | `webdav/xml/*.py`, `xml/*.py`, `webdav/protocol.py`, `engine/{calendar_expand,recurrence_limit,freebusy,filter,time_range,validation,reports,expand,alarm_filter,proppatch}.py` |
| **A3 — Authorization, Locks & Concurrency** | `TB-S2` | `webdav/engine/{acl,lock,if_header,principals,principal_reports}.py`, `webdav/server/{access,locks,copymove_ops}.py`, `webdav/server/handlers/{acl,lock,collection,propfind,proppatch,report}.py`, `server/handlers/*.py` |
| **A4 — Storage & Path Canonicalization** | `TB-CORE`, `TB-S3` | `webdav/protocol.py`, `webdav/store/{types,sqlite_*,memory*}.py`, `store/{schema.sql,sqlite*,memory,principal,cache}.py` |
| **A5 — Client, Discovery & Credentials** | `TB-C1`, `TB-C2` | `client/{srv,discovery,client,sync,transport}.py`, `webdav/client/{transport,client,sync,lock}.py`, `webdav/client/auth/*.py`, `client/auth/**`, `cli/{auth,client}.py` |
