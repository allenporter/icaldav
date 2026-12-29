# Embeddable Server & CLI

Use `icaldav.server` to mount a CalDAV and WebDAV server inside any `aiohttp` or ASGI 3.0 application, backed by `SQLiteStore`, `FilesystemStore`, or `MemoryStore`. For local development or simple self-hosting, the companion `icaldav serve` command wraps the same router.

For standalone WebDAV without CalDAV, see [Embeddable WebDAV Server](webdav-server.md). For architecture diagrams and storage protocol details, see [Architecture](../ARCHITECTURE.md). For client integration against your server, see [Client & Local-First Sync](client-sync.md).

## Embedding `create_app` or `CalDavRouter`

For local development or a single-user service, pass a store and `default_user` to `create_app`:

```python
from aiohttp import web

from icaldav.server import create_app
from icaldav.store import SQLiteStore

app = create_app(SQLiteStore("calendar.db"), default_user="user")
web.run_app(app, host="127.0.0.1", port=8080)
```

For authenticated or multi-user deployments, omit `default_user` and pass `auth=HttpAuthConfig(...)` with a `PrincipalStore` (see [Authentication & Principals](#authentication-and-principals) below). You cannot pass both `auth` and `default_user`; `CalDavRouter` raises `ValueError` if both are set.

Use `CalDavRouter` directly when you want access to the router instance (`router.store`, `router.ctx`, `router.policy`, `router.webdav_router`) before calling `router.create_app()`.

### Mounting Under a Path Prefix (`base_path`)

To serve CalDAV under a prefix such as `/dav` inside an existing `aiohttp` application, pass the same prefix as `base_path` and mount it with `add_subapp`:

```python
from aiohttp import web

from icaldav.server import create_app, register_well_known_redirect
from icaldav.store import MemoryStore

parent = web.Application()
caldav_app = create_app(MemoryStore(), default_user="user", base_path="/dav")
parent.add_subapp("/dav", caldav_app)
register_well_known_redirect(parent, "/dav")
```

`base_path` prefixes outbound `<DAV:href>` values and the `/.well-known/caldav` redirect target while keeping store and ACL keys canonical. `normalize_base_path` strips trailing slashes automatically. `aiohttp`'s `add_subapp` does not match prefixes containing spaces, so use a plain path-absolute prefix without spaces.

Native clients (Apple Calendar, Thunderbird, DAVx⁵) probe `/.well-known/caldav` at the **domain root**. `register_well_known_redirect(parent, "/dav")` wires the domain-root `301` redirect to `/dav/` on your parent `aiohttp` app (returning `405` on non-discovery methods per RFC 6764 §5). For ASGI mounts (`app.mount("/dav", ...)`), add the equivalent `/.well-known/caldav` -> `/dav/` redirect in your host ASGI app or reverse proxy.

### Mounting in ASGI 3.0 (FastAPI / Starlette)

To embed `CalDavRouter` inside an ASGI 3.0 application without running a separate `aiohttp` server, call `create_asgi_app(...)` (or `CalDavRouter.create_asgi_app()`), which returns `icaldav.server.AsgiApp` (`icaldav.webdav.server.asgi.AsgiApp`) configured with the router's `base_path` and `client_max_size`:

```python
from contextlib import asynccontextmanager

from fastapi import FastAPI

from icaldav.server import create_asgi_app
from icaldav.store import SQLiteStore

caldav_asgi = create_asgi_app(
    SQLiteStore("calendar.db"),
    default_user="user",
    base_path="/dav",
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await caldav_asgi.startup()
    try:
        yield
    finally:
        await caldav_asgi.cleanup()


app = FastAPI(lifespan=lifespan)
app.mount("/dav", caldav_asgi)
```

Starlette and FastAPI `Mount` do not always forward ASGI lifespan events to mounted sub-apps. `AsgiApp` runs startup lazily on the first HTTP request if needed, so host apps that do not forward lifespan must still call `await caldav_asgi.cleanup()` during shutdown to close backing stores cleanly.

## Authentication and Principals

`HttpAuthConfig` from `icaldav.server` accepts `basic_verifier`, `bearer_verifier`, `digest_provider`, or any combination (raising `ValueError` if none is provided). `icaldav.server.auth` ships constant-time mapping helpers `dict_basic_verifier`, `dict_bearer_verifier`, and `dict_digest_verifier` (with `DigestAuthProvider`), or you can pass custom async callables:

- `BasicVerifier`: `async def verify(username: str, password: str) -> str | None`
- `BearerVerifier`: `async def verify(token: str) -> str | None`

A production deployment behind a TLS-terminating reverse proxy (Caddy, nginx, Traefik) pairs `HttpAuthConfig(trust_forwarded_proto=True)` with a `PrincipalStore` giving each user their own `calendar_home_path`. For static or config-driven users, pair `SQLiteStore("calendar.db")` with `MemoryPrincipalStore([alice])` (for dynamic persisted users added at runtime, use `SQLitePrincipalStore("calendar.db")` with `await principal_store.add_principal(...)` or implement `PrincipalStore` against your host app's user directory):

```python
from aiohttp import web

from icaldav.server import HttpAuthConfig, create_app
from icaldav.server.auth import dict_basic_verifier
from icaldav.store import MemoryPrincipalStore, PrincipalInfo, SQLiteStore

alice = PrincipalInfo(
    user_id="alice",
    principal_path="/principals/alice/",
    calendar_home_path="/calendars/alice/",
    email="mailto:alice@example.com",
)
app = create_app(
    SQLiteStore("calendar.db"),
    principal_store=MemoryPrincipalStore([alice]),
    auth=HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "change-me"}),
        # Behind a trusted TLS proxy that sets X-Forwarded-Proto: https.
        # For local plaintext HTTP dev, pass require_tls_for_basic=False instead.
        trust_forwarded_proto=True,
    ),
    owner_href=alice.principal_path,
)

web.run_app(app, host="127.0.0.1", port=8080)
```

Defaults on `icaldav.server.HttpAuthConfig`:

| Field | Default | Notes |
| :--- | :--- | :--- |
| `realm` | `"CalDAV"` | Printable ASCII string sent in `WWW-Authenticate` |
| `allow_anonymous` | `False` | When `True`, requests without `Authorization` run as unauthenticated, except `PROPFIND` asking for `DAV:current-user-principal` still returns `401` (RFC 6764 §7) |
| `exempt_paths` | `frozenset({"/.well-known/caldav", "/.well-known/caldav/"})` | Applies to `GET` and `HEAD` only; `PROPFIND` is still authenticated when `allow_anonymous=False` |
| `require_tls_for_basic` | `True` | Enforces RFC 4918 §20.1 by refusing HTTP Basic challenges and credentials over insecure connections; pass `False` only for local loopback development |
| `trust_forwarded_proto` | `False` | When `True`, treats a single unambiguous `X-Forwarded-Proto: https` header as secure; only enable when clients cannot bypass your reverse proxy |

Any request carrying a malformed, duplicate, or invalid `Authorization` header always returns `401 Unauthorized` with `Cache-Control: no-store`, even when `allow_anonymous=True`.

### Principals and Fail-Closed RFC 3744 ACLs

Authentication middleware establishes a `user_id` string on the request. `PrincipalStore` (`SQLitePrincipalStore` or `MemoryPrincipalStore` from `icaldav.store`) maps that `user_id` to a `PrincipalInfo`:

- `user_id`: identifier returned by your verifier or `default_user`.
- `principal_path`: canonical URL path (normalized to leading and trailing slashes, such as `"/principals/alice/"`).
- `calendar_home_path`: value exposed in `CALDAV:calendar-home-set` (defaults to `"/"`; use per-user prefixes such as `"/calendars/alice/"` in multi-user servers).
- `email`: address string (defaults to `""`, stored `NOT NULL` in SQLite; do not pass `None`).
- `display_name`: optional display name.
- `alternate_uris`: tuple of alternate URI strings (RFC 3744 §4.1).
- `group_members`: tuple of direct member principal paths (RFC 3744 §4.3); group membership resolves recursively via SQL CTE in `SQLitePrincipalStore` (which `MemoryPrincipalStore` also inherits on `:memory:`).

`MemoryStore`, `SQLiteStore`, and `FilesystemStore` all implement `AclStore`, so RFC 3744 ACL enforcement is always active on `CalDavRouter`:

1. Startup fails fast: passing an `AclStore` without `auth` or `default_user` raises `ValueError` instead of serving `403` to every request, and passing `auth` without an explicit `principal_store` also raises `ValueError`.
2. Unknown authenticated users fail closed: if your verifier accepts a `user_id` that does not exist in `principal_store`, privilege checks deny access with `403 <D:need-privileges>` rather than treating the caller as `DAV:unauthenticated`.
3. Default owner ACL: when no explicit ACL row is stored for a collection or resource, access falls back to `owner_href` (or `default_user`'s principal path when `owner_href` is unset). Pass `owner_href` explicitly when using `auth=HttpAuthConfig(...)`.
4. Single-user default principal: when `default_user` is set and `principal_store` is omitted, `CalDavRouter` creates a `MemoryPrincipalStore` seeded with `default_user`. When using `auth`, always pass an explicit `principal_store` seeded with matching user records.

## Storage Backends and Lifecycle

| Backend | Persistence | When to use |
| :--- | :--- | :--- |
| `SQLiteStore(db_path)` | Single SQLite file (or `":memory:"`) | Persistent CalDAV/WebDAV servers (share `db_path` safely with `SQLitePrincipalStore(db_path)`) |
| `FilesystemStore(root_dir)` | Plain `.ics` / raw files in directories + `.icaldav/index.sqlite3` metadata index | Persistent servers where calendar collections and `.ics` files should stay directly inspectable on disk |
| `MemoryStore()` | SQLite `:memory:` | Unit tests, demos, and ephemeral servers |

`SQLiteStore` retains RFC 6578 deletion tombstones for 90 days and up to 10,000 entries per collection by default (`tombstone_max_age`, `tombstone_max_per_collection`; pass `None` to disable either limit). Call `await store.prune_tombstones()` periodically on long-running servers if you want to trigger cleanup outside write operations.

`CalDavRouter.create_app()` and `create_app()` register an `on_cleanup` hook that closes `store` (and `principal_store` when distinct and closable) when the `aiohttp` application shuts down. Do not reuse or query a `:memory:` store after shutting down its app.

Request and response limits default to `max_resource_size = 10 MiB`, `client_max_size = 1 MiB`, `max_multiget_hrefs = 1000`, and `max_free_busy_instances = 50_000` in `CalDavRouter`.

### Creating Your First Calendar Collection

A newly initialized store starts with only the root collection `/` and no calendar collections. Create a calendar collection with `icaldav client mkcalendar` (or `await client.mkcalendar(...)`) before uploading `.ics` events:

```bash
ICALDAV_PASSWORD=secret icaldav client mkcalendar http://127.0.0.1:8080/work/ -u alice
```

For multi-user sharing, configure per-collection access via the WebDAV `ACL` HTTP method (RFC 3744); see the ACL section of [Embeddable WebDAV Server](webdav-server.md) for wiring principals and ACLs.

### In-Process Testing with `MemoryStore`

`MemoryStore` and `MemoryPrincipalStore` run the same SQLite schema, unique `(collection_path, uid)` constraints, tombstones, and recursive group CTEs on `":memory:"` as disk stores. Use `aiohttp.test_utils.TestServer` to test CalDAV client integrations without Docker or external accounts:

```python
from aiohttp.test_utils import TestServer

from icaldav.client import CalDavClient, SyncedCalDavCalendar
from icaldav.server import create_app
from icaldav.store import MemoryStore, MemorySyncCache


async def test_calendar_sync() -> None:
    app = create_app(MemoryStore(), default_user="user")
    async with (
        TestServer(app) as server,
        MemorySyncCache() as cache,
        CalDavClient() as client,
    ):
        cal_url = str(server.make_url("/work/"))
        await client.mkcalendar(cal_url, displayname="Work")
        cal = SyncedCalDavCalendar(client, cal_url, cache)
        result = await cal.sync()
        assert result.errors == ()
```

## Reacting to Mutations (`MutationObserver`)

Use `MutationObserver` to bridge native-client CalDAV writes back into your host application—for example, pushing live UI updates over WebSockets, invalidating search indexes or caches, triggering automations, or writing audit logs—without polling the store. Subclass `MutationObserver` from `icaldav.server` (or `icaldav.webdav.server`), override only the hooks you need, and pass instances via `observers=[...]`:

```python
from icaldav.server import MutationObserver, create_app
from icaldav.store import MemoryStore
from icaldav.webdav.store.types import CollectionMeta, CollectionPath, ResourceMeta, ResourcePath


class ChangeLogger(MutationObserver):
    async def on_resource_put(
        self, path: ResourcePath, meta: ResourceMeta, *, created: bool
    ) -> None:
        print("created" if created else "updated", path.canonical, meta.etag)

    async def on_resource_delete(self, path: ResourcePath) -> None:
        print("deleted", path.canonical)

    async def on_collection_created(
        self, path: CollectionPath, meta: CollectionMeta
    ) -> None:
        print("collection created", path.canonical)

    async def on_collection_deleted(self, path: CollectionPath) -> None:
        print("collection deleted", path.canonical)


app = create_app(MemoryStore(), default_user="user", observers=[ChangeLogger()])
```

Key delivery guarantees:

| Aspect | Behavior |
| :--- | :--- |
| Post-commit & lock-free | Hooks are awaited in registration order after the store transaction commits and the write lock is released (before the HTTP response returns), so listeners can safely read the store without deadlocking. Offload slow external I/O to a queue or background task. |
| Covered operations | Fires for `PUT`, `DELETE`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE`, and unmapped `LOCK` creation. Does not fire for `PROPPATCH`, `ACL`, mapped `LOCK`, or `UNLOCK`. |
| Error isolation | `Exception` subclasses raised by a listener are logged and swallowed so downstream failures never break DAV HTTP responses or skip other observers (`asyncio.CancelledError` still propagates). |
| Canonical subtree paths | All paths are canonical (`base_path`-stripped). `on_collection_deleted(path)` fires once for the removed root rather than per descendant, so cache listeners should evict everything under `path`. |

## Running with `icaldav serve`

`icaldav serve` launches `create_app` directly from the shell:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Bind IP address |
| `--port` | `8080` | Bind port number |
| `--store` | `memory` | Backend choice: `memory`, `sqlite`, or `filesystem` |
| `--db` | `None` | SQLite file path (required with `--store sqlite`; `:memory:` is disallowed) |
| `--dir` | `None` | Directory path for plain `.ics` storage (required with `--store filesystem`) |
| `--base-path` | `""` | URL path prefix to mount the server under (e.g. `/dav`) |
| `--calendar` | `None` | Seed calendar collection(s) under the user's calendar home on startup (repeatable) |
| `--user`, `-u`, `--username` | `None` | Enables HTTP Basic Auth and disables dev-mode `default_user` (also read from `ICALDAV_USERNAME`; requires `ICALDAV_PASSWORD` or `--password`) |
| `--password`, `-p` | `None` | Basic Auth password (requires `--user` or `ICALDAV_USERNAME`; prefer `ICALDAV_PASSWORD`) |

Common invocations:

```bash
# Unauthenticated in-memory dev server with a seeded calendar (default_user="user")
icaldav serve --host 127.0.0.1 --port 8080 --calendar work

# Persistent SQLite server with HTTP Basic Auth
ICALDAV_PASSWORD=secret icaldav serve \
  --store sqlite \
  --db ./calendar.db \
  --user alice \
  --calendar work

# Plain .ics filesystem server mounted under /dav
ICALDAV_PASSWORD=secret icaldav serve \
  --store filesystem \
  --dir ./calendars \
  --base-path /dav \
  --user alice \
  --calendar work
```

Passing `--password` prints a warning to stderr because command-line arguments appear in process listings. Prefer the `ICALDAV_PASSWORD` environment variable. When `--store sqlite` starts, it loads or seeds the principal record for `--user` (or `user` in dev mode) in the same database file before creating the app. See [examples/README.md](../examples/README.md) for a step-by-step CLI walkthrough starting with `icaldav client mkcalendar`.

## Next Steps

- [Client & Local-First Sync](client-sync.md): Connect `CalDavClient` and `CalDavCalendar` to your server.
- [Server Compatibility](compatibility.md): Compare server quirks and live interop coverage.
- [Architecture](../ARCHITECTURE.md): Inspect the full layer DAG, schema tables, and compliance suites.
- [Guides Index](index.md): Return to the guides overview.
