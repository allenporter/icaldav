# Embeddable WebDAV Server

Use `icaldav.webdav.server` and `icaldav.webdav.store` to serve files and folders over WebDAV (RFC 4918, RFC 3744, RFC 6578) inside any `aiohttp` application. It works with standard desktop and CLI clients (macOS Finder, Windows Explorer, Cyberduck, rclone), has zero CalDAV or `ical` dependencies, and serves as the foundation that `CalDavRouter` builds on.

For CalDAV-specific setup and the `icaldav serve` CLI, see [Embeddable Server & CLI](server.md). For request flow and layer boundaries, see [Architecture](../ARCHITECTURE.md).

## Minimal Setup: Managed WebDAV Server

Pass an all-in-one store to `create_app` and run the returned `aiohttp.web.Application`:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store import MemoryStore

app = create_app(MemoryStore())
web.run_app(app, host="127.0.0.1", port=8080)
```

This starts an unauthenticated, world-writable WebDAV server in memory: any client can browse folders and upload, read, update, copy, move, or delete files and folders. All-in-one stores (`MemoryStore` and `SQLiteStore` from `icaldav.webdav.store`, or `FilesystemStore` from `icaldav.store`) automatically enable custom file metadata ("dead properties"), write locks, and incremental sync tokens inside a single transaction.

For persistent storage in a single SQLite file with HTTP Basic authentication, swap `MemoryStore()` for `SQLiteStore("./dav.db")`:

```python
from aiohttp import web

from icaldav.webdav.server import HttpAuthConfig, create_app, dict_basic_verifier
from icaldav.webdav.store import SQLiteStore

auth = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "change-me"}),
    # Local plaintext HTTP example only; omit (default True) over TLS.
    require_tls_for_basic=False,
)
app = create_app(SQLiteStore("./dav.db"), auth=auth)
web.run_app(app, host="127.0.0.1", port=8080)
```

To turn off a capability on an all-in-one store, call `.as_storage(...)` explicitly (for example, `create_app(SQLiteStore("./dav.db").as_storage(locks=False))`).

Use `WebDavRouter` directly when you want to customize the server before building the `aiohttp` app (for example, registering custom HTTP methods such as `MKCALENDAR` via `router.add_method_handler(...)`, wiring `WebDavExtensions`, tuning `client_max_size`, or inspecting `router.ctx`) before calling `router.create_app()`.

### Mounting Under a Path Prefix (`base_path`)

To mount WebDAV under a subpath such as `/dav` inside an existing `aiohttp` application, pass the same prefix as `base_path` and attach it with `add_subapp`:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store import MemoryStore

parent = web.Application()
dav_app = create_app(MemoryStore(), base_path="/dav")
parent.add_subapp("/dav", dav_app)
```

`base_path` ensures URLs returned to WebDAV clients (`<DAV:href>`) include the `/dav` prefix while storage and ACL paths stay rooted at `/`. Use a plain path-absolute prefix without spaces (`aiohttp`'s `add_subapp` does not match prefixes containing spaces).

To embed WebDAV in an ASGI 3.0 application (FastAPI, Starlette), call `create_asgi_app(...)` (or `WebDavRouter(...).create_asgi_app()`) from `icaldav.webdav.server` and mount the returned `AsgiApp` at `base_path`, calling `await dav_asgi.cleanup()` during host shutdown.

## Exposing an Existing Directory or Custom Backend

### Serve an existing folder on disk (`DirectoryStore`)

If `/foo` already has files on disk (or other processes edit files in `/foo`), use `DirectoryStore("/foo")` to expose it live over WebDAV without a metadata database:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store import DirectoryStore, SQLiteLockStore, WebDavStorage

# Live directory view (pass read_only=True for a browse/download-only mirror).
files = DirectoryStore("/foo")

# Optional: compose standalone SQLite sidecars for locks, properties, or sync.
app = create_app(WebDavStorage(files=files, locks=SQLiteLockStore("./dav-locks.db")))
web.run_app(app, host="127.0.0.1", port=8080)
```

`DirectoryStore` reads and writes `/foo` directly (inferring `Content-Type` from filenames), rejects symlinks and non-regular files (FIFOs, sockets, devices), and commits uploads atomically via temp files and `os.replace`. Pass `read_only=True` to reject all mutating methods with `403 Forbidden`.

By contrast, `FilesystemStore` (in `icaldav.store`) is an indexed managed directory that stores uploaded files on disk alongside an internal `.icaldav/index.sqlite3` database; pre-existing files or out-of-band disk edits do not appear in `FilesystemStore`.

### Composing standalone sidecars (`WebDavStorage`)

When using a minimal backend such as `DirectoryStore` or a custom `WebDavStore`, pass a bare store for basic file operations (`GET`/`HEAD` with `Range`, `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `POST`, `PROPFIND`, `OPTIONS`), or bundle standalone sidecars via `WebDavStorage(files=..., ...)`:

| Field | Protocol | What it enables | Standalone sidecars |
| :--- | :--- | :--- | :--- |
| `properties` | `PropertyStore` | Lets clients attach and query custom metadata attributes ("dead properties") on files and folders (`PROPPATCH` / `PROPFIND`, RFC 4918 §9.2) | `MemoryPropertyStore`, `SQLitePropertyStore` |
| `locks` | `LockStore` | Lets clients take exclusive or shared write locks while editing so concurrent writers do not overwrite each other (`LOCK`, `UNLOCK`, `If`, RFC 4918 §6). Locks expire on a timeout and require clients to send their lock token back on writes | `MemoryLockStore`, `SQLiteLockStore` |
| `acls` | `AclStore` | Restricts which users or groups (principals) can read, modify, or manage specific files and folders using per-path access control lists (`ACL`, RFC 3744) | `MemoryAclStore`, `SQLiteAclStore` |
| `sync` | `SyncStore` | Tracks changes and deletions with incremental sync tokens so clients can ask what changed since their last sync instead of listing every file (`DAV:sync-collection`, RFC 6578) | `MemorySyncStore`, `SQLiteSyncStore` |

### Atomicity, Concurrency, and Shutdown

`WebDavRouter` allows one mutating request at a time across the entire server (via a single router-level `asyncio.Lock`) so concurrent writes cannot race across parent and child paths. Reads (`GET`, `HEAD`, `PROPFIND`, `REPORT`) run concurrently without acquiring the lock.

All-in-one stores (`SQLiteStore`, `MemoryStore`, `FilesystemStore`) set `WebDavStorage.transaction` so file writes, dead properties, locks, ACLs, and sync entries commit in one atomic transaction. When composing separate external backends (such as `DirectoryStore` + `SQLiteLockStore`), `transaction` is `None` and there is no cross-store two-phase commit.

`create_app()` registers an `on_cleanup` hook that closes every distinct closable store and sidecar wired into the router (including standalone SQLite sidecars and `principal_store`) on shutdown. By default, `max_resource_size` is 10 MiB (`None` disables the cap) and `WebDavRouter`'s `client_max_size` (XML request bodies) is 1 MiB.

## Authentication and Multi-User ACLs

Without `auth` or `acls`, every request runs unauthenticated and can access any path. Passing `auth=HttpAuthConfig(...)` requires clients to log in; adding `principal_store` (`SQLitePrincipalStore` or `MemoryPrincipalStore` from `icaldav.webdav.store`) enables fail-closed per-path RFC 3744 ACL enforcement automatically on all-in-one stores:

```python
from aiohttp import web

from icaldav.webdav.server import HttpAuthConfig, create_app, dict_basic_verifier
from icaldav.webdav.store import SQLitePrincipalStore, SQLiteStore, WebDavPrincipal

db_path = "./dav.db"
alice = WebDavPrincipal(user_id="alice", principal_path="/principals/alice/")
principals = SQLitePrincipalStore(db_path, principals=[alice])
auth = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "change-me"}),
    # Local plaintext HTTP example only; omit (default True) over TLS.
    require_tls_for_basic=False,
)
app = create_app(
    SQLiteStore(db_path),
    principal_store=principals,
    auth=auth,
    owner_href=alice.principal_path,
)
web.run_app(app, host="127.0.0.1", port=8080)
```

`SQLiteStore` and `SQLitePrincipalStore` in `icaldav.webdav.store` can share the same SQLite database file safely. Seed `principals=[...]` are inserted idempotently on first connect (missing `user_id`s only), so restarts never overwrite persisted edits. `HttpAuthConfig` supports HTTP Basic, Bearer, and Digest authentication with the same verifier contracts described in [Embeddable Server & CLI](server.md#authentication-httpauthconfig), defaulting to `realm="WebDAV"` and `exempt_paths=frozenset()`.

When ACLs are active, `WebDavRouter` fails closed (unregistered users receive `403`) and validates startup configuration:

1. Active `WebDavStorage.acls` without `principal_store` — or `principal_store` without active `WebDavStorage.acls` (such as `store.as_storage(locks=False)` without `acls=True`, or any store with `auth`/`default_user`) — raises `ValueError`.
2. Active `WebDavStorage.acls` without either `auth` or `default_user` raises `ValueError`.
3. Passing both `auth` and `default_user` raises `ValueError`.

## Customizing Behavior (`WebDavPolicy`, `WebDavExtensions`, and Observers)

Subclass `WebDavPolicy` from `icaldav.webdav.server` to enforce application rules on what clients can upload, delete, move, or modify (for example, rejecting unsupported file types, validating uploads as chunks stream in without buffering large files in memory, or adding custom response headers). Raise `DavHttpError` from any hook to reject a request:

```python
from aiohttp import web

from icaldav.webdav.server import DavHttpError, WebDavPolicy, create_app
from icaldav.webdav.store import MemoryStore, ResourceMeta, ResourcePath


class TextOnlyPolicy(WebDavPolicy):
    async def check_put(
        self,
        request: web.Request,
        path: ResourcePath,
        *,
        content_type: str,
        content_length: int | None,
        existing: ResourceMeta | None,
    ) -> None:
        if not content_type.startswith("text/"):
            raise DavHttpError(415, "Unsupported Media Type: text/* required")


app = create_app(MemoryStore(), policy=TextOnlyPolicy())
```

Other hooks on `WebDavPolicy` include `wrap_put_stream`, `check_mkcol`, `check_delete`, `check_copy`, `check_move`, `check_lock_unmapped`, `validate_proppatch`, `new_member_name`, `max_resource_size_error`, `get_response_headers`, and `allow_propfind_infinity` (defaults to `False`, returning `403`).

Use `WebDavExtensions` (with `WebDavRouter` and `router.add_method_handler(...)`) when building a specialized protocol such as CalDAV or CardDAV on top of WebDAV. To run indexing, webhooks, or cache invalidation after committed writes, deletes, and moves, pass `observers=[...]` implementing `MutationObserver` (see [Reacting to Mutations](server.md#reacting-to-mutations-mutationobserver)).

## Implementing a Custom `WebDavStore`

To expose your own backend (such as object storage, a database, or a virtual tree) as a WebDAV folder hierarchy, implement `WebDavStore` from `icaldav.webdav.store`:

| Method | Contract |
| :--- | :--- |
| `get_resource_meta(path)` | Return `ResourceMeta` or `None` (returns `None` for collections and `'/'`) |
| `get_collection_meta(path)` | Return `CollectionMeta` or `None` (never `None` for `'/'`) |
| `list_children(collection)` | Return direct child `CollectionMeta \| ResourceMeta` sorted by `item.path.canonical` |
| `create_collection(path)` | Create an empty collection (`FileExistsError` for `'/'` or existing paths, `FileNotFoundError` if parent is missing) |
| `open_read(path, *, start=0, end=None)` | Return an `AsyncIterator[bytes]` yielding bytes in `[start, end)` |
| `write_resource(path, stream, *, content_type, expected_length=None)` | Stage and atomically commit `stream`, returning `ResourceMeta` with a strong quoted ETag |
| `delete_resource(path)` | Delete a resource (`IsADirectoryError` for collections and `'/'`) |
| `delete_collection(path)` | Delete a collection and its descendants (`ValueError` for `'/'`, `NotADirectoryError` for a resource) |
| `close()` | Release underlying resources |

If your backend supports native operations, you can also implement optional protocols from `icaldav.webdav.store.protocols`: `TransactionalStore` (atomic multi-step writes), `ResourceCopyMoveStore` and `CollectionCopyMoveStore` (server-side copy/move without re-streaming bytes), and `OverwriteDeleteStore` (preserving direct root locks on overwrite).

## Next Steps

- [Embeddable Server & CLI](server.md): Add CalDAV (`CalDavRouter`), `icaldav.store.SQLiteStore`, and the `icaldav serve` CLI.
- [Architecture](../ARCHITECTURE.md): Inspect the WebDAV request pipeline, CalDAV composition, and compliance suites.
- [Guides Index](index.md): Return to the guides overview.
