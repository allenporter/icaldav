# WebDAV Server API Design (Working Backwards)

This document captures the target user journeys, ideal end-user guide, and API gaps for `icaldav.webdav.server` and `icaldav.webdav.store`. It serves as a design reference for follow-up API improvements; for the currently implemented API, see [Embeddable WebDAV Server](../guides/webdav-server.md).

## Target User Journeys

1. **Drop-in managed WebDAV server**: Embed a persistent WebDAV folder (`SQLiteStore` or managed directory) that macOS Finder, Windows Explorer, Cyberduck, and rclone can mount out of the box with locks, custom attributes, and sync tokens enabled by default.
2. **Existing directory or custom backend**: Expose an existing directory on disk (`/foo`) live over WebDAV, or wrap a custom backend (object storage, database, virtual tree) via `WebDavStore`, optionally attaching standalone sidecars.
3. **Multi-user access control (ACLs)**: Configure login plus users/groups (`PrincipalStore`) and fail-closed per-path ACLs without CalDAV-specific fields leaking into WebDAV setup.
4. **Embedded and reactive app integration**: Mount WebDAV under a subpath (`base_path="/dav"`), enforce custom admission/streaming upload rules (`WebDavPolicy`), and react to committed file changes (`MutationObserver`).
5. **Protocol composition**: Build higher-level DAV protocols (CalDAV, CardDAV, custom DAV) on top of `WebDavRouter` using `WebDavExtensions` and `add_method_handler(...)`.

---

## Target Guide (Ideal API)

> [!NOTE]
> The code snippets below describe the **target** API, not the currently implemented API. See [API Gaps vs. Current Implementation](#api-gaps-vs-current-implementation) below.

### 1. Quickstart: Managed WebDAV Server

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store import MemoryStore

app = create_app(MemoryStore())
web.run_app(app, host="127.0.0.1", port=8080)
```

This creates an unauthenticated, world-writable WebDAV server in memory. Any client can browse folders and upload, read, edit, copy, move, and delete files, with write locks, custom file attributes (dead properties), and incremental sync tokens enabled automatically.

For persistent storage, swap `MemoryStore()` for either:
- `SQLiteStore("./dav.db")`: stores files and all metadata in a single SQLite database.
- `ManagedDirectoryStore("./dav-data")`: stores uploaded files as regular files on disk and keeps metadata (ETags, locks, custom attributes, sync history) in an internal SQLite index.

```python
from aiohttp import web

from icaldav.webdav.server import HttpAuthConfig, create_app, dict_basic_verifier
from icaldav.webdav.store import ManagedDirectoryStore

auth = HttpAuthConfig(
    basic_verifier=dict_basic_verifier({"alice": "change-me"}),
    require_tls_for_basic=False,  # Local dev only; omit (default True) over TLS.
)
app = create_app(ManagedDirectoryStore("./dav-data"), auth=auth)
web.run_app(app, host="127.0.0.1", port=8080)
```

All-in-one stores (`MemoryStore`, `SQLiteStore`, `ManagedDirectoryStore`) enable properties, locks, and sync automatically in a single transaction. Pass `None` to opt out of a feature (for example, `lock_store=None` to disable locking).

### 2. Exposing an Existing Folder or Custom Backend

If `/foo` already contains files (or other processes edit files in `/foo`), use `DirectoryStore("/foo")` to expose it live over WebDAV:

```python
from aiohttp import web

from icaldav.webdav.server import create_app
from icaldav.webdav.store import DirectoryStore, SQLiteLockStore

# Live directory view (add read_only=True for a browse/download-only mirror).
store = DirectoryStore("/foo")

# Optional: add locks so Finder / Explorer can edit files safely.
app = create_app(store, lock_store=SQLiteLockStore("./dav-locks.db"))
web.run_app(app, host="127.0.0.1", port=8080)
```

`DirectoryStore` reads and writes `/foo` directly without requiring an index. Standalone sidecars (`SQLiteLockStore`, `SQLitePropertyStore`, `SQLiteSyncStore`) attach only the extra RFC capabilities needed, and `create_app()` closes both `store` and any attached sidecars on app shutdown.

To expose a custom backend (S3, database, virtual tree), implement `WebDavStore` from `icaldav.webdav.store` and pair it with the same standalone sidecars.

### 3. Multi-User Access Control (ACLs)

```python
from aiohttp import web

from icaldav.webdav.server import HttpAuthConfig, create_app, dict_basic_verifier
from icaldav.webdav.store import Principal, SQLitePrincipalStore, SQLiteStore


async def build_app() -> web.Application:
    principals = SQLitePrincipalStore("./dav.db")
    alice = await principals.ensure_principal(
        Principal(user_id="alice", principal_path="/principals/alice/")
    )
    auth = HttpAuthConfig(
        basic_verifier=dict_basic_verifier({"alice": "change-me"}),
        require_tls_for_basic=False,
    )
    return create_app(
        SQLiteStore("./dav.db"),
        principal_store=principals,  # Automatically enables fail-closed ACLs on SQLiteStore
        auth=auth,
        owner_href=alice.principal_path,
    )


web.run_app(build_app(), host="127.0.0.1", port=8080)
```

### 4. Embedding, Rules, Observers, and Protocol Extensions

- Mount under a path prefix with `base_path="/dav"` + `parent.add_subapp("/dav", dav_app)`.
- Enforce application rules and streaming upload validation via `WebDavPolicy`.
- React to committed writes, deletes, and moves via `MutationObserver`.
- Layer higher-level DAV protocols (CalDAV, CardDAV) via `WebDavRouter`, `WebDavExtensions`, and `router.add_method_handler(...)`.

---

## API Gaps vs. Current Implementation

| # | Gap | Current behavior | Target behavior |
| :--- | :--- | :--- | :--- |
| 1 | Sidecar auto-wiring on all-in-one stores | `WebDavRouter(store)` leaves properties, locks, ACLs, and sync off unless `store` is passed again to `property_store=`, `lock_store=`, `acl_store=`, `sync_store=` | Auto-enable `property_store`, `lock_store`, `sync_store` when `store` implements them (opt out via `None`), and auto-enable `acl_store` when `principal_store` is passed |
| 2 | Public `icaldav.webdav.store` facade | `icaldav/webdav/store/__init__.py` has no exports; callers import from internal submodules (`memory`, `memory_sidecars`, `sqlite_sidecars`, `protocols`, `types`) | Export public store protocols, value types, built-in stores, and sidecars from `icaldav.webdav.store` |
| 3 | WebDAV vs. CalDAV store placement | `SQLiteStore`, `FilesystemStore`, and `SQLitePrincipalStore` live in `icaldav.store`, and `PrincipalInfo` includes CalDAV's `calendar_home_path` | Provide WebDAV-native stores and `WebDavPrincipal` / `SQLitePrincipalStore` without CalDAV fields |
| 4 | Live existing-directory store | `FilesystemStore` is an indexed managed store (`.icaldav/index.sqlite3`) and does not serve pre-existing or externally edited files | Distinguish `ManagedDirectoryStore` (indexed) from a live passthrough `DirectoryStore` (or document passthrough as out of scope) |
| 5 | External sidecar cleanup | `WebDavRouter.create_app()` closes `store` and `principal_store`, but not standalone external sidecar stores | Close all distinct closable sidecars in `on_cleanup` |
| 6 | In-memory store defaults | `MemoryWebDavStore` only implements basic `WebDavStore`, requiring 4 separate `Memory*Store` sidecars for full WebDAV | Offer an all-in-one in-memory WebDAV store (or clearly distinguish minimal vs. full in-memory stores) |
