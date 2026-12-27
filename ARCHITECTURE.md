# Architecture

This document maps `icaldav`'s current module boundaries, `icaldav.webdav` composition, storage protocols, and compliance verification commands. The original pre-implementation design proposal is archived in [`docs/design-early.md`](docs/design-early.md).

For usage guides, see [Guides Index](guides/index.md), [Client & Local-First Sync](guides/client-sync.md), [Embeddable Server & CLI](guides/server.md), and [Server Compatibility](guides/compatibility.md). Contributor conventions live in [`AGENTS.md`](AGENTS.md), and live interop setup lives in [`tests/integration/README.md`](tests/integration/README.md).

## Layer DAG

`script/check-architecture` enforces a strict acyclic dependency graph across top-level CalDAV layers and `icaldav.webdav.*` sublayers using AST import inspection.

```mermaid
flowchart TD
    cli["icaldav.cli"]
    client["icaldav.client"]
    server["icaldav.server"]
    xml["icaldav.xml"]
    engine["icaldav.engine"]
    store["icaldav.store"]
    protocol["icaldav.protocol"]

    wclient["icaldav.webdav.client"]
    wserver["icaldav.webdav.server"]
    wxml["icaldav.webdav.xml"]
    wengine["icaldav.webdav.engine"]
    wstore["icaldav.webdav.store"]
    wprotocol["icaldav.webdav.protocol"]

    cli --> client
    cli --> server
    cli --> wclient
    cli --> wserver
    client --> xml
    client --> wclient
    server --> xml
    server --> wserver
    xml --> engine
    xml --> wxml
    engine --> store
    engine --> wengine
    store --> protocol
    store --> wstore
    protocol --> wprotocol

    wclient --> wxml
    wserver --> wxml
    wxml --> wengine
    wengine --> wstore
    wstore --> wprotocol
```

Arrows show primary vertical dependencies; each layer may also import lower layers in its own stack or the corresponding and lower `icaldav.webdav.*` layers, as declared in `ALLOWED_LAYER_IMPORTS` inside `script/check-architecture`. No cycles and no upward imports are allowed.

### Hard Layer Rules

`script/check-architecture` fails CI on any violation of these invariants:

| Rule | Scope |
| :--- | :--- |
| Forbidden third-party imports | `protocol`, `webdav.__init__`, and `webdav.protocol` cannot import `aiohttp`, `xml`, `defusedxml`, `ical`, `aiosqlite`, or `sqlite3` (`webdav.protocol` also forbids `yarl`); `store` and `engine` cannot import `aiohttp`, `xml`, or `defusedxml`; `webdav.xml` forbids `aiohttp`, `ical`, `aiosqlite`, and `sqlite3`; `webdav.client` and `webdav.server` forbid `ical` |
| No XML parsing in handlers | Server handlers route XML parsing and serialization through `icaldav/xml/` and `icaldav/webdav/xml/` |
| Single XML parser entry point | Raw `xml.etree` parsing APIs (`fromstring`, `parse`, `iterparse`, etc.) are restricted to `icaldav/webdav/xml/codec.py` |
| Single cohesive return types | Server handlers raise typed HTTP exceptions (`DavHttpError`) rather than returning `Result | web.Response` unions |
| No cross-layer private imports | Modules cannot import `_private` symbols from another layer |
| No lint suppressions | `# type: ignore` and `# noqa` are rejected across production code |
| Module size ceiling | Modules are capped at 650 lines (`MAX_MODULE_LINES`) to encourage cohesive submodules |
| Clean-room spec isolation | `tests/spec/schema.py`, `oracle_policy.py`, `invariant_schema.py`, `invariant_registry.py`, `*_oracle.py`, and `predicates/*.py` cannot import `icaldav`, `aiohttp`, `ical`, `caldav_bridge`, `wire_helpers`, `scenario_runner`, or `conftest` |
| Test mock hygiene | Tests use `unittest.mock.patch` rather than pytest `monkeypatch` |

## Composition over `icaldav.webdav`

Generic HTTP/WebDAV protocol mechanics live in `icaldav.webdav` (RFC 4918, RFC 3744, RFC 6578) with zero `ical` dependency. CalDAV specializes each layer by composition:

- `icaldav.protocol` extends `icaldav.webdav.protocol` with CalDAV XML tags, namespaces, media types, `ICalComponent`, `CalDavPrivilege`, and `WELL_KNOWN_CALDAV`.
- `icaldav.store` builds `CalendarStore`, `PrincipalStore`, `SQLiteStore`, and `MemoryStore` over `icaldav.webdav.store` (`WebDavStore`, `PropertyStore`, `LockStore`, `AclStore`, `SyncStore`).
- `icaldav.engine` layers iCalendar validation, `calendar-query` filtering, `free-busy-query`, recurrence expansion, and `CALDAV:read-free-busy` ACL aggregation on top of `icaldav.webdav.engine`.
- `icaldav.xml` layers CalDAV report and property codecs on top of `icaldav.webdav.xml`.
- `icaldav.client.CalDavClient` composes `icaldav.webdav.client.WebDavClient` with CalDAV error subclasses (`CALDAV_ERROR_CLASSES`), discovery (`icaldav.client.discovery`), optional DNS SRV/TXT (`icaldav.client.srv`), and `CalDavSyncManager`.
- `icaldav.server.CalDavRouter` composes `icaldav.webdav.server.WebDavRouter` with `CalDavPolicy` (calendar-only `PUT` validation, `text/calendar` charset checks, UID uniqueness, collection-location checks, unmapped `LOCK` rejection) and `build_caldav_extensions` (`MKCALENDAR`, `/.well-known/caldav`, CalDAV live properties, and `REPORT` handlers).
- `icaldav.server.HttpAuthConfig` subclasses `icaldav.webdav.server.auth.HttpAuthConfig` with `realm="CalDAV"` and `exempt_paths` containing `/.well-known/caldav` and `/.well-known/caldav/` (exempt for `GET`/`HEAD` only).

Package `__init__.py` files stay intentionally narrow: `icaldav/__init__.py` is minimal, while `icaldav.client`, `icaldav.server`, and `icaldav.store` export their primary entry points and public submodules via `__all__`.

## Storage Contracts: `CalendarStore`, `SyncCache`, and `PrincipalStore`

`icaldav` separates server storage, client sync caching, and identity lookup into three distinct protocols so clients do not carry server-only state and servers remain decoupled from credential verification.

| Protocol | Implementations | Side | Purpose & persisted state |
| :--- | :--- | :--- | :--- |
| `CalendarStore` (`icaldav.store.types`) | `SQLiteStore`, `MemoryStore` | Server | Collections, raw `.ics` resources, ETags, UIDs, RFC 6578 sequence tokens and tombstones, dead properties, ACL JSON, locks |
| `SyncCache` (`icaldav.store.cache`) | `SQLiteSyncCache`, `MemorySyncCache` | Client | Cached `.ics` resources, ETags, UIDs, and opaque remote `DAV:sync-token` values only (no tombstones, ACLs, locks, or dead properties) |
| `PrincipalStore` (`icaldav.store.types` / `icaldav.store.principal`) | `SQLitePrincipalStore`, `InMemoryPrincipalStore` | Server | Maps authenticated `user_id` to `PrincipalInfo` (`principal_path`, `calendar_home_path`, email, display name, alternate URIs, direct group members) |

`MemoryStore`, `MemorySyncCache`, and `InMemoryPrincipalStore` reuse their SQLite counterparts on `":memory:"`, so in-memory tests exercise the same SQL queries, constraints, and recursive group-membership CTEs as production disk databases.

Server SQLite tables live in `icaldav/store/schema.sql` (frozen v1 baseline) and advance via explicit migrations in `icaldav/store/sqlite_base.py` (`_SCHEMA_VERSION = 3`):

- `collections`, `resources`, and `tombstones` store hierarchy, payload metadata, unique `(collection_path, uid)` enforcement, and RFC 6578 delta history.
- `principals` (plus alternate URI and group membership tables added in v2) backs RFC 3744 / RFC 5397 discovery and recursive group expansion.
- `properties`, `acls`, and `locks` persist dead properties, serialized ACLs, and RFC 4918 write locks.

Client sync caching uses a separate two-table schema (`sync_tokens` and `cached_resources`) defined directly in `icaldav/store/cache.py`.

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
| `./script/check-live-server` | Run client interop or spec suites against Radicale or Baïkal |

GitHub Pages deploys via `.github/workflows/pages.yaml` by running `python script/build_doc.py -o site`, which emits both the HTML site and link-rewritten `site/llms.txt`.

## RFC Tracking & Clean-Room Verification

Normative requirements are tracked in `docs/rfcs/status/index.yaml` and per-RFC YAML files against mirrored RFC texts in `docs/rfcs/rfc*.txt`:

- RFC 4791 (CalDAV)
- RFC 4918 (WebDAV)
- RFC 6578 (WebDAV Collection Synchronization)
- RFC 3744 (WebDAV Access Control Protocol)
- RFC 5397 (WebDAV Current Principal Extension)
- RFC 6764 (Locating CalDAV and CardDAV Services)

Run `./script/check-rfc-coverage --details` for live counts of `production_grade`, `prototype`, and `pending` requirements instead of relying on static numbers in prose. Planned, blocked, and out-of-scope specs (such as RFC 6638 scheduling and RFC 8607 managed attachments) are recorded in `docs/rfcs/status/index.yaml`. For how clean-room invariants, predicates, and differential oracles work, see [`tests/spec/README.md`](tests/spec/README.md).
