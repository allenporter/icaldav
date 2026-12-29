# Architecture

`icaldav` is built around a self-contained WebDAV core (`icaldav.webdav`, with zero `ical` dependency) and layers CalDAV (`icaldav.*`) on top by composition. This document maps how requests move through `WebDavRouter`, how `CalDavRouter` plugs into it, the storage contracts, and the layer rules enforced by `script/check-architecture`.

For usage guides, see [Guides Index](guides/index.md), [Embeddable WebDAV Server](guides/webdav-server.md), [Embeddable Server & CLI](guides/server.md), [Client & Local-First Sync](guides/client-sync.md), and [Server Compatibility](guides/compatibility.md). Contributor conventions live in [`AGENTS.md`](AGENTS.md), and live interop setup lives in [`tests/integration/README.md`](tests/integration/README.md).

## WebDAV Server Pipeline

`WebDavRouter` (`icaldav.webdav.server`) handles HTTP/WebDAV (RFC 4918, RFC 3744, RFC 6578) by separating transport/middleware, XML wire codecs, pure domain evaluation, and storage:

```mermaid
flowchart LR
    req["HTTP Request (aiohttp)"]
    mw["Middleware (errors, auth, path validation)"]
    handlers["Method Handlers (resource, collection, propfind, lock, acl, report)"]
    xml["icaldav.webdav.xml (safe expat parser & XML encoders)"]
    engine["icaldav.webdav.engine (IR models, ACL tree, If/Range, prop eval)"]
    storage["WebDavStorage (files, properties, locks, acls, sync, transaction)"]

    req --> mw --> handlers
    handlers --> xml
    handlers --> engine
    handlers --> storage
    xml --> engine
    engine --> storage
```

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| HTTP shell & middleware | `icaldav/webdav/server/` | Wires `WebDavContext`, error mapping (`DavHttpError`, `PermissionError` -> `403`, domain mappers), optional HTTP auth (`Basic`/`Bearer`/`Digest`), path canonicalization, ACL checks (`access.py`), lock/`If` enforcement (`locks.py`), and post-commit `MutationObserver` delivery |
| Method handlers | `icaldav/webdav/server/handlers/` | Thin `aiohttp` adapters grouped by verb family (`resource`, `collection`, `propfind`, `proppatch`, `copymove`, `report`, `acl`, `lock`, `options`); never import `xml.etree` directly |
| XML codecs | `icaldav/webdav/xml/` | Single safe expat entry point in `codec.py` (DTD/entity/XXE rejection, nesting depth cap) plus request parsers and multistatus/error/lock/ACL encoders |
| Pure domain engine | `icaldav/webdav/engine/` | Zero-`aiohttp`, zero-XML IR models, live property specs, RFC 3744 privilege tree, `If`/`Range` parsers, `base_path`/origin helpers (`paths.py`), and PROPFIND/principal-report evaluators |
| Storage bundle | `icaldav/webdav/store/` | `WebDavStorage(files, properties, locks, acls, sync, transaction)` coordinates a streaming `WebDavStore` with optional RFC sidecars and an optional atomic transaction coordinator |

## Composing CalDAV over `icaldav.webdav`

CalDAV (`icaldav.server.CalDavRouter`) does not duplicate HTTP routing, locking, ACLs, or XML framing. It composes `WebDavRouter` through three extension points:

```mermaid
flowchart TD
    caldav["CalDavRouter (icaldav.server)"]
    policy["CalDavPolicy (wrap_put_stream .ics validation, UID uniqueness)"]
    ext["WebDavExtensions (CalDAV live props, calendar-query/multiget/freebusy REPORTs, CALDAV:read-free-busy)"]
    wk["MKCALENDAR handler + /.well-known/caldav middleware"]
    webdav["WebDavRouter (icaldav.webdav.server)"]

    caldav --> policy --> webdav
    caldav --> ext --> webdav
    caldav --> wk --> webdav
```

Each CalDAV package mirrors and composes over its `icaldav.webdav.*` counterpart:

- `icaldav.protocol` extends `icaldav.webdav.protocol` with CalDAV XML tags, namespaces, media types, `ICalComponent`, `CalDavPrivilege`, and `WELL_KNOWN_CALDAV`.
- `icaldav.store` builds `CalendarStore`, `PrincipalStore`, `SQLiteStore`, `FilesystemStore`, and `MemoryStore` over `icaldav.webdav.store` protocols and `WebDavStorageProvider`.
- `icaldav.engine` layers iCalendar validation, `calendar-query` filtering, `free-busy-query`, recurrence expansion, and `CALDAV:read-free-busy` ACL aggregation on top of `icaldav.webdav.engine`.
- `icaldav.xml` layers CalDAV report and property codecs on top of `icaldav.webdav.xml`.
- `icaldav.client.CalDavClient` composes `icaldav.webdav.client.WebDavClient` with CalDAV error subclasses (`CALDAV_ERROR_CLASSES`), discovery (`icaldav.client.discovery`), optional DNS SRV/TXT (`icaldav.client.srv`), and `CalDavSyncManager`.
- `icaldav.server.HttpAuthConfig` subclasses `icaldav.webdav.server.auth.HttpAuthConfig` with `realm="CalDAV"` and `exempt_paths` containing `/.well-known/caldav` and `/.well-known/caldav/` (exempt for `GET`/`HEAD` only), and `icaldav.webdav.server.asgi.AsgiApp` (`create_asgi_app()` / `router.create_asgi_app()`) bridges `WebDavRouter` and `CalDavRouter` into ASGI 3.0 frameworks (FastAPI, Starlette).

Package `__init__.py` files stay intentionally narrow: `icaldav/__init__.py` is minimal, while `icaldav.client`, `icaldav.server`, `icaldav.store`, `icaldav.webdav.client`, `icaldav.webdav.server`, and `icaldav.webdav.store` export their primary entry points and public contracts via `__all__`.

## Storage Contracts

`icaldav` separates generic WebDAV storage, CalDAV server storage, client sync caching, and principal directories into distinct contracts:

| Contract | Implementations | Layer | Purpose & persisted state |
| :--- | :--- | :--- | :--- |
| `WebDavStore` / `WebDavStorage` (`icaldav.webdav.store`) | `SQLiteStore`, `MemoryStore`, `DirectoryStore` + standalone `Memory*Store` / `SQLite*Store` sidecars | WebDAV server | Streaming raw files/collections, optional dead properties, RFC 4918 write locks, RFC 3744 ACLs, RFC 6578 sync tokens, and optional single-transaction coordinator |
| `WebDavPrincipalStore` (`icaldav.webdav.store`) | `SQLitePrincipalStore`, `MemoryPrincipalStore` | WebDAV server | Maps `user_id` to `WebDavPrincipal` (`principal_path`, email, display name, alternate URIs, recursive group membership) in isolated `webdav_principals*` tables |
| `CalendarStore` (`icaldav.store`) | `SQLiteStore`, `MemoryStore`, `FilesystemStore` | CalDAV server | Collections, raw `.ics` resources, ETags, UIDs, RFC 6578 sequence tokens and tombstones, dead properties, ACL JSON, locks; implements `WebDavStorageProvider` (`as_storage()`) |
| `PrincipalStore` (`icaldav.store`) | `SQLitePrincipalStore`, `MemoryPrincipalStore` | CalDAV server | Extends principal metadata with `PrincipalInfo.calendar_home_path` for `CALDAV:calendar-home-set` discovery |
| `SyncCache` (`icaldav.store`) | `SQLiteSyncCache`, `MemorySyncCache` | CalDAV client | Cached `.ics` resources, ETags, UIDs, and opaque remote `DAV:sync-token` values only (no tombstones, ACLs, locks, or dead properties) |

All in-memory SQLite-backed stores reuse their SQLite counterparts on `":memory:"`, so in-memory tests exercise the same SQL queries, constraints, and recursive group-membership CTEs as disk databases. WebDAV-native SQLite stores (`icaldav.webdav.store.SQLiteStore`, `SQLitePrincipalStore`, and standalone SQLite sidecars) create tables with `CREATE TABLE IF NOT EXISTS` without modifying `PRAGMA user_version`, allowing safe DB file sharing.

CalDAV server SQLite tables live in `icaldav/store/schema.sql` (frozen v1 baseline) and advance via explicit migrations in `icaldav/store/sqlite_base.py`. Client sync caching uses a separate two-table schema (`sync_tokens` and `cached_resources`) defined in `icaldav/store/cache.py`.

## Enforced Layer DAG & Hard Rules

`script/check-architecture` enforces a strict acyclic import DAG (`ALLOWED_LAYER_IMPORTS`) across all top-level `icaldav.*` layers and `icaldav.webdav.*` sublayers using AST inspection:

- **WebDAV stack (bottom to top)**: `webdav.protocol` / `webdav.auth` -> `webdav.store` -> `webdav.engine` -> `webdav.xml` -> `webdav.client` & `webdav.server`.
- **CalDAV stack (bottom to top)**: `protocol` -> `store` -> `engine` -> `xml` -> `client` & `server` -> `cli`, where each CalDAV layer may import lower CalDAV layers and its corresponding or lower `webdav.*` layers.

`script/check-architecture` fails CI on any violation of these invariants:

| Rule | Scope |
| :--- | :--- |
| Forbidden third-party imports | `protocol`, `webdav.__init__`, `webdav.protocol`, and `webdav.auth` cannot import `aiohttp`, `xml`, `defusedxml`, `ical`, `aiosqlite`, or `sqlite3` (`webdav.protocol` and `webdav.auth` also forbid `yarl`); `store` and `engine` cannot import `aiohttp`, `xml`, or `defusedxml`; `webdav.xml` forbids `aiohttp`, `ical`, `aiosqlite`, and `sqlite3`; `webdav.client` and `webdav.server` forbid `ical` |
| No XML parsing in handlers | Server handlers route XML parsing and serialization through `icaldav/xml/` and `icaldav/webdav/xml/` |
| Single XML parser entry point | Raw `xml.etree` parsing APIs (`fromstring`, `parse`, `iterparse`, etc.) are restricted to `icaldav/webdav/xml/codec.py` |
| Single cohesive return types | Server handlers raise typed HTTP exceptions (`DavHttpError`) rather than returning `Result \| web.Response` unions |
| No cross-layer private imports | Modules cannot import `_private` symbols from another layer |
| No lint suppressions | `# type: ignore` and `# noqa` are rejected across production code |
| Module size ceiling | Modules are capped at 650 lines (`MAX_MODULE_LINES`) to encourage cohesive submodules |
| Clean-room spec isolation | `tests/spec/schema.py`, `oracle_policy.py`, `invariant_schema.py`, `invariant_registry.py`, `*_oracle.py`, and `predicates/*.py` cannot import `icaldav`, `aiohttp`, `ical`, `caldav_bridge`, `wire_helpers`, `scenario_runner`, or `conftest` |
| Test mock hygiene | Tests use `unittest.mock.patch` rather than pytest `monkeypatch` |

## Development, Compliance, and Verification Commands

| Command | Purpose |
| :--- | :--- |
| `./script/bootstrap` | Initialize or repair the local development environment via `uv` |
| `./script/test` | Run pytest in parallel (disables pytest `monkeypatch` plugin) |
| `./script/lint` | Run `pre-commit` (`ruff`, `ty`, `codespell`, etc.), `check-architecture`, `check-rfc-coverage`, and `check-predicate-quality --ratchet` |
| `python script/build_doc.py` | Build the `pdoc` HTML site and embedded Markdown guides into `site/` |
| `./script/check-compliance` | Run `tests/compliance/` and `tests/spec/` followed by `script/check-rfc-coverage` |
| `./script/check-rfc-coverage --details` | Print per-RFC maturity, unbacked requirements, and Diff/PBT status |
| `./script/check-predicate-quality --ratchet` | Audit spec predicate mutation kill rates and unused live test keys |
| `./script/check-litmus --check-baseline` | Run `notroj/litmus` against `WebDavRouter` (see [`docs/litmus-baseline.md`](docs/litmus-baseline.md)) |
| `./script/check-caldavtester --check-baseline` | Run Apple/Cyrus `CalDAVTester` against `CalDavRouter` (see [`docs/caldavtester-baseline.md`](docs/caldavtester-baseline.md)) |
| `./script/check-caldav-server-tester --check-baseline` | Run `python-caldav/caldav-server-tester` against `CalDavRouter` (see [`docs/caldav-server-tester-baseline.md`](docs/caldav-server-tester-baseline.md)) |
| `./script/check-live-server` | Run client interop or spec suites against Radicale or Baïkal (see [`tests/interop/README.md`](tests/interop/README.md) for curated native-client wire fixtures) |

GitHub Pages deploys via `.github/workflows/pages.yaml` by running `python script/build_doc.py -o site`, which emits both the HTML site and link-rewritten `site/llms.txt`.

## RFC Tracking & Clean-Room Verification

Normative requirements are tracked in `docs/rfcs/status/index.yaml` and per-RFC YAML files against mirrored RFC texts in `docs/rfcs/rfc*.txt`:

- RFC 4791 (CalDAV)
- RFC 4918 (WebDAV)
- RFC 6578 (WebDAV Collection Synchronization)
- RFC 3744 (WebDAV Access Control Protocol)
- RFC 5397 (WebDAV Current Principal Extension)
- RFC 6764 (Locating CalDAV and CardDAV Services)
- RFC 7809 (CalDAV Time Zones by Reference)

Run `./script/check-rfc-coverage --details` for live counts of `production_grade`, `prototype`, and `pending` requirements instead of relying on static numbers in prose. Planned, blocked, and out-of-scope specs are recorded in `docs/rfcs/status/index.yaml`. For how clean-room invariants, predicates, and differential oracles work, see [`tests/spec/README.md`](tests/spec/README.md).
