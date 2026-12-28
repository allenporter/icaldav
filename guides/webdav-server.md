# Embeddable WebDAV Server

Use `icaldav.webdav.server` to serve files and folders over WebDAV (RFC 4918, RFC 3744, RFC 6578) inside any `aiohttp` application. It streams resource bytes directly to and from storage with no `ical` or CalDAV dependencies, and serves as the foundation that `CalDavRouter` builds on.

For CalDAV-specific setup and the `icaldav serve` CLI, see [Embeddable Server & CLI](server.md). For layer boundaries and internal request flow, see [Architecture](../ARCHITECTURE.md).

## Minimal Setup

Pass any `WebDavStore` to `create_app` and run the returned `aiohttp.web.Application`:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store.memory import MemoryWebDavStore

app = create_app(MemoryWebDavStore())
web.run_app(app, host="127.0.0.1", port=8080)
```

This starts an unauthenticated, world-writable WebDAV server in memory: any client can browse folders and upload, read, update, copy, move, or delete files and folders. With only a `WebDavStore`, it supports streaming `GET` and `HEAD` (including HTTP `Range` and `If-Range`), `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `POST` add-member, `PROPFIND`, and `OPTIONS`.

Use `WebDavRouter` directly when you want to customize the server before building the `aiohttp` app (for example, registering custom HTTP methods such as `MKCALENDAR` via `router.add_method_handler(...)`, or inspecting the wired `router.ctx`) before calling `router.create_app()`.

### Mounting Under a Path Prefix (`base_path`)

To mount WebDAV under a subpath such as `/dav` inside an existing `aiohttp` application, pass the same prefix as `base_path` and attach it with `add_subapp`:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store.memory import MemoryWebDavStore

parent = web.Application()
dav_app = create_app(MemoryWebDavStore(), base_path="/dav")
parent.add_subapp("/dav", dav_app)
```

`base_path` ensures URLs returned to WebDAV clients (`<DAV:href>`) include the `/dav` prefix while your storage and ACL paths stay clean at `/...`. Use a plain path-absolute prefix without spaces (`aiohttp`'s `add_subapp` does not match prefixes containing spaces).

## Enabling RFC Capabilities with Sidecars

Optional WebDAV features are decoupled into four independent sidecar protocols in `icaldav.webdav.store.protocols`. Each capability activates only when you pass its sidecar to `WebDavRouter` or `create_app`:

| Keyword argument | Protocol | What it enables | Standalone sidecars |
| :--- | :--- | :--- | :--- |
| `property_store` | `PropertyStore` | Lets clients attach and query custom metadata attributes ("dead properties") on files and folders (`PROPPATCH` / `PROPFIND`, RFC 4918 §9.2) | `MemoryPropertyStore`, `SQLitePropertyStore` |
| `lock_store` | `LockStore` | Lets clients take exclusive or shared write locks on files and folders while editing so concurrent writers do not overwrite each other (`LOCK`, `UNLOCK`, `If`, RFC 4918 §6). Locks expire on a timeout and require clients to send their lock token back on writes | `MemoryLockStore`, `SQLiteLockStore` |
| `acl_store` | `AclStore` | Restricts which users or groups (principals) can read, modify, or manage specific files and folders using per-path access control lists (`ACL`, RFC 3744). Requires `principal_store` and either `auth` or `default_user` | `MemoryAclStore`, `SQLiteAclStore` |
| `sync_store` | `SyncStore` | Tracks changes and deletions with incremental sync tokens so clients can ask what changed since their last sync instead of listing every file in a folder (`DAV:sync-collection` REPORT, RFC 6578) | `MemorySyncStore`, `SQLiteSyncStore` |

`SQLiteStore` and `FilesystemStore` (from `icaldav.store`) are all-in-one stores that implement `WebDavStore` plus all four sidecar protocols. `FilesystemStore` stores uploaded file bodies as regular files on disk while keeping metadata, locks, dead properties, ACLs, and sync tokens in `<root_dir>/.icaldav/index.sqlite3`. Because `FilesystemStore` is an indexed store rather than a live directory mirror, pre-existing files on disk or edits made outside WebDAV do not appear; to expose an existing directory live, implement a custom `WebDavStore`.

`WebDavRouter` does not auto-detect sidecar interfaces on `store`, so pass `store` explicitly for each capability you want to turn on:

```python
from aiohttp import web

from icaldav.store import FilesystemStore, PrincipalInfo, SQLitePrincipalStore
from icaldav.webdav.server import HttpAuthConfig, create_app, dict_basic_verifier


async def build_app() -> web.Application:
    store = FilesystemStore("./dav-data")
    principal_store = SQLitePrincipalStore("./dav-principals.db")
    try:
        alice = await principal_store.ensure_principal(
            PrincipalInfo(
                user_id="alice",
                principal_path="/principals/alice/",
                calendar_home_path="/",
                email="mailto:alice@example.com",
            )
        )
        auth = HttpAuthConfig(
            basic_verifier=dict_basic_verifier({"alice": "change-me"}),
            # Local plaintext HTTP example only; omit (default True) over TLS.
            require_tls_for_basic=False,
        )
        return create_app(
            store,
            property_store=store,
            lock_store=store,
            acl_store=store,
            sync_store=store,
            principal_store=principal_store,
            auth=auth,
            owner_href=alice.principal_path,
        )
    except BaseException:
        await store.close()
        await principal_store.close()
        raise


web.run_app(build_app(), host="127.0.0.1", port=8080)
```

For in-memory testing or ephemeral servers, pair `MemoryWebDavStore` (`icaldav.webdav.store.memory`) with `MemoryPropertyStore`, `MemoryLockStore`, `MemoryAclStore`, and `MemorySyncStore` (`icaldav.webdav.store.memory_sidecars`). Standalone SQLite sidecars (`SQLitePropertyStore`, `SQLiteLockStore`, `SQLiteAclStore` in `icaldav.webdav.store.sqlite_sidecars`, and `SQLiteSyncStore` in `icaldav.webdav.store.sqlite_sync_sidecar`) also work alongside custom `WebDavStore` backends.

### Atomicity, Concurrency, and Shutdown Tradeoffs

`WebDavRouter` serializes mutating requests through a router-level `asyncio.Lock` so concurrent operations cannot race across ancestor and descendant paths. Reads (`GET`, `HEAD`, `PROPFIND`, `REPORT`) remain lock-free.

When `store` implements `TransactionalStore` and all enabled sidecars are the same `store` object, mutations commit in a single store transaction. When you wire separate external sidecar objects, there is no cross-store two-phase commit: base-store writes commit before sidecar updates.

`create_app()` registers an `on_cleanup` hook that closes `store` (and `principal_store` when distinct and closable). If you pass standalone SQLite sidecar instances, close them in your own `app.on_cleanup` callback.

By default, `max_resource_size` is 10 MiB (`None` disables the cap) and `client_max_size` (XML request bodies) is 1 MiB.

## Authentication and ACLs

Without `auth` or `acl_store`, every request runs without authentication and can read or modify any path. Passing `auth=HttpAuthConfig(...)` requires clients to log in before accessing the server; adding `acl_store` and `principal_store` further restricts individual files and folders to specific users and groups.

`HttpAuthConfig` from `icaldav.webdav.server` supports HTTP Basic, Bearer, and Digest authentication with the same verifier contracts described in [Embeddable Server & CLI](server.md#authentication-httpauthconfig). Its defaults differ from `icaldav.server.HttpAuthConfig` in two ways:

- `realm` defaults to `"WebDAV"` (instead of `"CalDAV"`).
- `exempt_paths` defaults to `frozenset()` (no `/.well-known/caldav` exemption).

When `acl_store` is configured, `WebDavRouter` enforces fail-closed RFC 3744 checks (unregistered users are denied with `403`) and validates startup configuration:

1. Passing `acl_store` without `principal_store` (`WebDavPrincipalStore`) raises `ValueError`.
2. Passing `acl_store` without either `auth` or `default_user` raises `ValueError`, because anonymous callers would receive `403` on every request.
3. Passing both `auth` and `default_user` raises `ValueError`.

## Customizing Behavior with `WebDavPolicy` and `WebDavExtensions`

### Admission and Streaming Hooks (`WebDavPolicy`)

Subclass `WebDavPolicy` from `icaldav.webdav.server` to enforce application rules on what clients can upload, delete, move, or modify (for example, rejecting unsupported file types, validating uploads as chunks stream in without buffering large files in memory, or adding custom response headers). Raise `DavHttpError` from any hook to reject a request:

```python
from aiohttp import web

from icaldav.webdav.server import DavHttpError, WebDavPolicy, create_app
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.types import ResourceMeta, ResourcePath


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


app = create_app(MemoryWebDavStore(), policy=TextOnlyPolicy())
```

Other hooks on `WebDavPolicy` include `wrap_put_stream` (inspect or validate upload chunks without buffering generic WebDAV payloads), `check_mkcol`, `check_delete`, `check_copy`, `check_move`, `check_lock_unmapped`, `validate_proppatch`, `new_member_name`, `max_resource_size_error`, `get_response_headers`, and `allow_propfind_infinity` (defaults to `False`, returning `403`).

### Protocol Extensions (`WebDavExtensions`) and Observers

Use `WebDavExtensions` when building a specialized protocol (such as CalDAV or CardDAV) on top of `WebDavRouter`. It lets you plug in custom live properties (`property_specs`, `property_builder`), collection types (`extra_resource_types`), `REPORT` queries (`report_handlers`), capability advertisements (`dav_capabilities`, `extra_allow_methods`), privileges (`supported_privileges`), and domain `error_mappers`. Pair it with `router.add_method_handler(...)` to add custom HTTP methods such as `MKCALENDAR`.

To run your own code (such as search indexing, webhooks, or cache invalidation) after clients write, delete, or move files, pass `observers=[...]` implementing `MutationObserver`. See [Reacting to Mutations](server.md#reacting-to-mutations-mutationobserver) for delivery order, transaction, and error-isolation semantics.

## Implementing a Custom `WebDavStore`

To expose your own backend (such as object storage, a database, or a virtual filesystem) as a WebDAV folder tree, implement the `WebDavStore` protocol in `icaldav.webdav.store.protocols`:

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

Metadata methods never read resource bodies, so `PROPFIND`, `HEAD`, and conditional checks stay lightweight.

If your backend supports native operations, you can also implement optional protocols from `icaldav.webdav.store.protocols`: `TransactionalStore` (atomic multi-step writes), `ResourceCopyMoveStore` and `CollectionCopyMoveStore` (server-side copy/move without re-streaming file bytes), and `OverwriteDeleteStore` (atomic overwrite cleanup).

## Next Steps

- [Embeddable Server & CLI](server.md): Add CalDAV (`CalDavRouter`), `SQLiteStore`, and the `icaldav serve` CLI.
- [Architecture](../ARCHITECTURE.md): Inspect the `icaldav.webdav` layer DAG, storage schemas, and compliance suites.
- [Guides Index](index.md): Return to the guides overview.
