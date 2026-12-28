# Embeddable WebDAV Server

Use `icaldav.webdav.server` to mount a standalone WebDAV server (RFC 4918, RFC 3744, RFC 6578) inside any `aiohttp` application. It operates directly on streaming byte storage with no `ical` or CalDAV dependencies, and serves as the foundation that `CalDavRouter` composes on top of.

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

With only a `WebDavStore`, `WebDavRouter` supports streaming `GET` and `HEAD` (including HTTP `Range` and `If-Range`), `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `POST` add-member, `PROPFIND`, and `OPTIONS`.

Use `WebDavRouter` directly when you need the router instance (`router.ctx`, `router.add_method_handler(...)`) before calling `router.create_app()`.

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

`base_path` prefixes outbound `<DAV:href>` values while keeping store and ACL keys canonical. Use a plain path-absolute prefix without spaces (`aiohttp`'s `add_subapp` does not match prefixes containing spaces).

## Enabling RFC Capabilities with Sidecars

Optional WebDAV features are decoupled into four independent sidecar protocols in `icaldav.webdav.store.protocols`. Each capability activates only when you pass its sidecar to `WebDavRouter` or `create_app`:

| Keyword argument | Protocol | RFC capability unlocked | Built-in implementations |
| :--- | :--- | :--- | :--- |
| `property_store` | `PropertyStore` | Dead properties (`PROPPATCH` / `PROPFIND`, RFC 4918 §9.2) | `MemoryPropertyStore`, `SQLitePropertyStore`, `SQLiteStore`, `FilesystemStore` |
| `lock_store` | `LockStore` | Level 2 write locks (`LOCK`, `UNLOCK`, `If`, RFC 4918 §6) | `MemoryLockStore`, `SQLiteLockStore`, `SQLiteStore`, `FilesystemStore` |
| `acl_store` | `AclStore` | Access control (`ACL`, privilege checks, RFC 3744) | `MemoryAclStore`, `SQLiteAclStore`, `SQLiteStore`, `FilesystemStore` |
| `sync_store` | `SyncStore` | Collection sync (`DAV:sync-collection` REPORT, RFC 6578) | `MemorySyncStore`, `SQLiteSyncStore`, `SQLiteStore`, `FilesystemStore` |

`WebDavRouter` does not auto-detect sidecar interfaces on `store`. If you use a unified persistent store such as `FilesystemStore` or `SQLiteStore` from `icaldav.store`, pass it explicitly for each capability you want to enable:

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

`HttpAuthConfig` from `icaldav.webdav.server` supports HTTP Basic, Bearer, and Digest authentication with the same verifier contracts described in [Embeddable Server & CLI](server.md#authentication-httpauthconfig). Its defaults differ from `icaldav.server.HttpAuthConfig` in two ways:

- `realm` defaults to `"WebDAV"` (instead of `"CalDAV"`).
- `exempt_paths` defaults to `frozenset()` (no `/.well-known/caldav` exemption).

When `acl_store` is configured, `WebDavRouter` enforces fail-closed RFC 3744 checks and validates startup configuration:

1. Passing `acl_store` without `principal_store` (`WebDavPrincipalStore`) raises `ValueError`.
2. Passing `acl_store` without either `auth` or `default_user` raises `ValueError`, because anonymous callers would receive `403` on every request.
3. Passing both `auth` and `default_user` raises `ValueError`.

## Customizing Behavior with `WebDavPolicy` and `WebDavExtensions`

### Admission and Streaming Hooks (`WebDavPolicy`)

Subclass `WebDavPolicy` from `icaldav.webdav.server` to enforce custom validation, size errors, response headers, or streaming body inspection. Raise `DavHttpError` from any hook to reject a request:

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

Use `WebDavExtensions` when layering a higher-level DAV protocol (such as CalDAV or CardDAV) on top of `WebDavRouter`. It lets you register custom live `property_specs`, a `property_builder`, `extra_resource_types`, `report_handlers`, `dav_capabilities`, `extra_allow_methods`, `supported_privileges`, `supported_reports_resolver`, `principal_report_config`, and domain `error_mappers`. Pair it with `router.add_method_handler(...)` to add custom HTTP methods such as `MKCALENDAR`.

To react to committed writes, deletes, and moves without polling the store, pass `observers=[...]` implementing `MutationObserver`. See [Reacting to Mutations](server.md#reacting-to-mutations-mutationobserver) for delivery order, transaction, and error-isolation semantics.

## Implementing a Custom `WebDavStore`

To back `WebDavRouter` with a custom storage engine (such as object storage or a virtual filesystem), implement the `WebDavStore` protocol in `icaldav.webdav.store.protocols`:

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

If your backend supports native operations, you can also implement optional optimization and atomicity protocols from `icaldav.webdav.store.protocols`: `TransactionalStore`, `ResourceCopyMoveStore`, `CollectionCopyMoveStore`, and `OverwriteDeleteStore`.

## Next Steps

- [Embeddable Server & CLI](server.md): Add CalDAV (`CalDavRouter`), `SQLiteStore`, and the `icaldav serve` CLI.
- [Architecture](../ARCHITECTURE.md): Inspect the `icaldav.webdav` layer DAG, storage schemas, and compliance suites.
- [Guides Index](index.md): Return to the guides overview.
