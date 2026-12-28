# Embeddable Server & CLI

Use `icaldav.server` to mount a CalDAV and WebDAV server inside any `aiohttp` or ASGI 3.0 application, backed by `SQLiteStore`, `FilesystemStore`, or `MemoryStore`. For local development or simple self-hosting, the companion `icaldav serve` command wraps the same router.

For standalone WebDAV without CalDAV, see [Embeddable WebDAV Server](webdav-server.md). For architecture diagrams and storage protocol details, see [Architecture](../ARCHITECTURE.md). For client integration against your server, see [Client & Local-First Sync](client-sync.md).

## Embedding `create_app` or `CalDavRouter`

For standalone hosting, pass a store to `create_app` and run it with `aiohttp.web.run_app`:

```python
from aiohttp import web

from icaldav.server import HttpAuthConfig, create_app
from icaldav.server.auth import dict_basic_verifier
from icaldav.store import PrincipalInfo, SQLitePrincipalStore, SQLiteStore


async def build_app() -> web.Application:
    db_path = "calendar.db"
    principal_store = SQLitePrincipalStore(db_path)
    store: SQLiteStore | None = None
    try:
        alice = await principal_store.ensure_principal(
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        )

        store = SQLiteStore(db_path)
        auth = HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "change-me"}),
            allow_anonymous=False,
            # Local plaintext HTTP example only; omit (default True) over TLS.
            require_tls_for_basic=False,
        )
        return create_app(
            store,
            principal_store=principal_store,
            auth=auth,
            owner_href=alice.principal_path,
        )
    except BaseException:
        # aiohttp only runs on_cleanup after startup completes.
        if store is not None:
            await store.close()
        await principal_store.close()
        raise


web.run_app(build_app(), host="127.0.0.1", port=8080)
```

For quick local development without credentials, omit `auth` and pass `default_user="user"` instead. You cannot pass both `auth` and `default_user`; `CalDavRouter` raises `ValueError` if both are set.

Use `CalDavRouter` directly when you want access to the router instance (`router.store`, `router.ctx`, `router.policy`, `router.webdav_router`) before calling `router.create_app()`.

### Mounting Under a Path Prefix (`base_path`)

To serve CalDAV under a prefix such as `/dav` inside an existing `aiohttp` application, pass the same prefix as `base_path` and mount it with `add_subapp`:

```python
from aiohttp import web

from icaldav.server import create_app
from icaldav.store import MemoryStore

parent = web.Application()
caldav_app = create_app(MemoryStore(), default_user="user", base_path="/dav")
parent.add_subapp("/dav", caldav_app)
```

`base_path` prefixes outbound `<DAV:href>` values and the `/.well-known/caldav` redirect target while keeping store and ACL keys canonical. `normalize_base_path` strips trailing slashes automatically. `aiohttp`'s `add_subapp` does not match prefixes containing spaces, so use a plain path-absolute prefix without spaces.

### Mounting in ASGI 3.0 (FastAPI / Starlette)

To embed `CalDavRouter` inside an ASGI 3.0 application without running a separate `aiohttp` server, call `CalDavRouter.create_asgi_app()` (which returns `icaldav.server.asgi.AsgiApp` configured with the router's `base_path` and `client_max_size`):

```python
from contextlib import asynccontextmanager

from fastapi import FastAPI

from icaldav.server import CalDavRouter
from icaldav.store import SQLiteStore

caldav_asgi = CalDavRouter(
    SQLiteStore("calendar.db"),
    default_user="user",
    base_path="/dav",
).create_asgi_app()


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

## Authentication (`HttpAuthConfig`)

`HttpAuthConfig` from `icaldav.server` accepts `basic_verifier`, `bearer_verifier`, `digest_provider`, or any combination (raising `ValueError` if none is provided). `icaldav.server.auth` ships constant-time mapping helpers `dict_basic_verifier`, `dict_bearer_verifier`, and `dict_digest_verifier` (with `DigestAuthProvider`), or you can pass custom async callables:

- `BasicVerifier`: `async def verify(username: str, password: str) -> str | None`
- `BearerVerifier`: `async def verify(token: str) -> str | None`

Defaults on `icaldav.server.HttpAuthConfig`:

| Field | Default | Notes |
| :--- | :--- | :--- |
| `realm` | `"CalDAV"` | Printable ASCII string sent in `WWW-Authenticate` |
| `allow_anonymous` | `False` | When `True`, requests without `Authorization` run as unauthenticated, except `PROPFIND` asking for `DAV:current-user-principal` still returns `401` (RFC 6764 §7) |
| `exempt_paths` | `frozenset({"/.well-known/caldav", "/.well-known/caldav/"})` | Applies to `GET` and `HEAD` only; `PROPFIND` is still authenticated when `allow_anonymous=False` |
| `require_tls_for_basic` | `True` | Enforces RFC 4918 §20.1 by refusing HTTP Basic challenges and credentials over insecure connections; pass `False` only for local loopback development or behind a TLS-terminating proxy without `trust_forwarded_proto=True` |
| `trust_forwarded_proto` | `False` | When `True`, treats a single unambiguous `X-Forwarded-Proto: https` header from a trusted reverse proxy as secure |

Any request carrying a malformed, duplicate, or invalid `Authorization` header always returns `401 Unauthorized` with `Cache-Control: no-store`, even when `allow_anonymous=True`.

## Principals and Fail-Closed RFC 3744 ACLs

Authentication middleware establishes a `user_id` string on the request. `PrincipalStore` (`SQLitePrincipalStore` or `InMemoryPrincipalStore` from `icaldav.store`) maps that `user_id` to a `PrincipalInfo`:

- `user_id`: identifier returned by your verifier or `default_user`.
- `principal_path`: canonical URL path (normalized to leading and trailing slashes, such as `"/principals/alice/"`).
- `calendar_home_path`: value exposed in `CALDAV:calendar-home-set` (defaults to `"/"`).
- `email`: address string (defaults to `""`, stored `NOT NULL` in SQLite; do not pass `None`).
- `display_name`: optional display name.
- `alternate_uris`: tuple of alternate URI strings (RFC 3744 §4.1).
- `group_members`: tuple of direct member principal paths (RFC 3744 §4.3); group membership resolves recursively via SQL CTE in `SQLitePrincipalStore` (which `InMemoryPrincipalStore` also inherits on `:memory:`).

`MemoryStore`, `SQLiteStore`, and `FilesystemStore` all implement `AclStore`, so RFC 3744 ACL enforcement is always active on `CalDavRouter`:

1. Startup fails fast: passing an `AclStore` without `auth` or `default_user` raises `ValueError` instead of serving `403` to every request.
2. Unknown authenticated users fail closed: if your verifier accepts a `user_id` that does not exist in `principal_store`, privilege checks deny access with `403 <D:need-privileges>` rather than treating the caller as `DAV:unauthenticated`.
3. Default owner ACL: when no explicit ACL row is stored for a collection or resource, access falls back to `owner_href` (or `default_user`'s principal path when `owner_href` is unset). Pass `owner_href` explicitly when using `auth=HttpAuthConfig(...)`.
4. Single-user default principal: if you omit `principal_store`, `CalDavRouter` creates an `InMemoryPrincipalStore` seeded with `default_user` (or `user_id="user"` when `default_user` is unset). When using custom usernames with `auth`, always seed matching records in `principal_store`.

## Storage Backends and Lifecycle

| Backend | Persistence | When to use |
| :--- | :--- | :--- |
| `SQLiteStore(db_path)` | Single SQLite file (or `":memory:"`) | Persistent CalDAV/WebDAV servers (share `db_path` safely with `SQLitePrincipalStore(db_path)`) |
| `FilesystemStore(root_dir)` | Plain `.ics` / raw files in directories + `.icaldav/index.sqlite3` metadata index | Persistent servers where calendar collections and `.ics` files should stay directly inspectable on disk |
| `MemoryStore()` | SQLite `:memory:` | Unit tests, demos, and ephemeral servers |

`SQLiteStore` retains RFC 6578 deletion tombstones for 90 days and up to 10,000 entries per collection by default (`tombstone_max_age`, `tombstone_max_per_collection`; pass `None` to disable either limit). Call `await store.prune_tombstones()` periodically on long-running servers if you want to trigger cleanup outside write operations.

`CalDavRouter.create_app()` and `create_app()` register an `on_cleanup` hook that closes `store` (and `principal_store` when distinct and closable) when the `aiohttp` application shuts down. Do not reuse or query a `:memory:` store after shutting down its app.

Request and response limits default to `max_resource_size = 10 MiB`, `client_max_size = 10 MiB`, `max_multiget_hrefs = 1000`, and `max_free_busy_instances = 50_000` in `CalDavRouter`.

### Creating Your First Calendar Collection

A newly initialized store starts with only the root collection `/` and no calendar collections. Create a calendar collection with `MKCALENDAR` (or `await client.mkcalendar(...)`) before uploading `.ics` events:

```bash
curl -u alice:secret -X MKCALENDAR http://127.0.0.1:8080/work/
```

For multi-user sharing, grant or restrict access on a collection via the WebDAV `ACL` HTTP method (RFC 3744) or `await store.set_acl(path, acl_json)` using serialized ACEs from `icaldav.webdav.engine.acl`.

### In-Process Testing with `MemoryStore`

`MemoryStore` and `InMemoryPrincipalStore` run the same SQLite schema, unique `(collection_path, uid)` constraints, tombstones, and recursive group CTEs on `":memory:"` as disk stores. Use `aiohttp.test_utils.TestServer` to test CalDAV client integrations without Docker or external accounts:

```python
from aiohttp.test_utils import TestServer

from icaldav.client import CalDavCalendar, CalDavClient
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
        cal = CalDavCalendar(client, cal_url, store=cache)
        result = await cal.sync()
        assert result.errors == ()
```

## Reacting to Mutations (`MutationObserver`)

To react immediately when CalDAV or WebDAV clients write to your server without polling the store, subclass `MutationObserver` from `icaldav.server` (or `icaldav.webdav.server`), override only the hooks you need, and pass instances via `observers=[...]` to `CalDavRouter`, `WebDavRouter`, or `create_app`:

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

Registration and lifecycle semantics:

| Aspect | Behavior |
| :--- | :--- |
| Registration | Routers snapshot `observers` into a tuple during `__init__`; mutating the passed list afterward has no effect. |
| Covered operations | Fires for `PUT` (including overwrites with identical bytes), `DELETE`, `MKCOL`, `MKCALENDAR`, `COPY`, `MOVE` (including cross-kind overwrites), and unmapped `LOCK` creation (`WebDavRouter` or custom policies that allow unmapped locks). Does not fire for `PROPPATCH`, `ACL`, mapped `LOCK`, or `UNLOCK`. |
| Delivery order | Payloads are snapshotted while holding the write lock and transaction, then awaited inline per event in observer registration order (`obs1(e1), obs2(e1), obs1(e2), obs2(e2)`) after the transaction exits and the write lock is released, before the HTTP response is sent. On `MOVE`, source deletion fires before destination creation (after any overwritten target deletion). Offload slow external I/O to a queue or background task with a strong task reference. |
| Transactions | On unified transactional stores, rolled-back transactions never fire hooks. With external sidecars or non-transactional stores, delivery is guaranteed on HTTP-success paths rather than across partial cross-store failures. |
| Error isolation | `Exception` subclasses raised by a listener are logged and swallowed so they never corrupt HTTP responses or skip other observers or subsequent events. `BaseException` (such as `asyncio.CancelledError`) propagates. |
| Subtrees & paths | `on_collection_deleted(path)` fires once for the removed root rather than once per descendant; cache listeners should evict everything under `path`. `COPY` with `Depth: infinity` and collection `MOVE` emit descendant `on_collection_created` and `on_resource_put` events parent-before-child. All paths are canonical (`base_path`-stripped). |

## Running with `icaldav serve`

`icaldav serve` launches `create_app` directly from the shell:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Bind IP address |
| `--port` | `8080` | Bind port number |
| `--store` | `memory` | Backend choice: `memory` or `sqlite` |
| `--db` | `None` | SQLite file path (required with `--store sqlite`; rejected with `--store memory` and `:memory:` is disallowed) |
| `--user` | `None` | Enables HTTP Basic Auth and disables dev-mode `default_user` (requires `ICALDAV_PASSWORD` or `--password`) |
| `--password` | `None` | Basic Auth password (requires `--user`; prefer `ICALDAV_PASSWORD`) |

Common invocations:

```bash
# Unauthenticated in-memory dev server (default_user="user")
icaldav serve --host 127.0.0.1 --port 8080

# Persistent SQLite server with HTTP Basic Auth
ICALDAV_PASSWORD=secret icaldav serve \
  --store sqlite \
  --db ./calendar.db \
  --user alice
```

Passing `--password` prints a warning to stderr because command-line arguments appear in process listings. Prefer the `ICALDAV_PASSWORD` environment variable. When `--store sqlite` starts, it loads or seeds the principal record for `--user` (or `user` in dev mode) in the same database file before creating the app.

## Next Steps

- [Client & Local-First Sync](client-sync.md): Connect `CalDavClient` and `CalDavCalendar` to your server.
- [Server Compatibility](compatibility.md): Compare server quirks and live interop coverage.
- [Architecture](../ARCHITECTURE.md): Inspect the full layer DAG, schema tables, and compliance suites.
- [Guides Index](index.md): Return to the guides overview.
