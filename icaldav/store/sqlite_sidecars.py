"""WebDAV property, ACL, and lock sidecar forwarding methods for `SQLiteStore`."""

from __future__ import annotations

from collections.abc import Sequence

from icaldav.store.sqlite_base import SQLiteBase, normalize_path
from icaldav.webdav.store.sqlite_locks import (
    create_lock_in_tx,
    delete_lock_in_tx,
    delete_locks_in_subtree_in_tx,
    get_lock_in_tx,
    get_locks_in_scope_batch_in_tx,
    get_locks_in_scope_in_tx,
    get_locks_in_subtree_in_tx,
    refresh_lock_in_tx,
)
from icaldav.webdav.store.sqlite_sidecars import (
    delete_acl_in_tx,
    delete_properties_in_tx,
    get_acl_in_tx,
    get_acls_batch_in_tx,
    get_properties_batch_in_tx,
    get_properties_in_tx,
    set_acl_in_tx,
    set_properties_in_tx,
)
from icaldav.webdav.store.types import (
    CollectionPath,
    LockRecord,
    NewLock,
    PropertyTag,
    ResourcePath,
)


class SQLiteSidecarOps(SQLiteBase):
    """Implements `PropertyStore`, `AclStore`, and `LockStore` directly on `SQLiteBase`."""

    async def get_properties(
        self, path: CollectionPath | ResourcePath | str
    ) -> dict[PropertyTag, str]:
        """Retrieve custom dead properties for a collection or resource path."""
        async with self.acquire_connection(write=False) as conn:
            return await get_properties_in_tx(conn, normalize_path(path))

    async def get_properties_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, dict[PropertyTag, str]]:
        """Retrieve custom dead properties keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_properties_batch_in_tx(
                conn, [normalize_path(p) for p in paths]
            )

    async def set_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        set_props: dict[PropertyTag, str],
        remove_props: list[PropertyTag] | None = None,
    ) -> None:
        """Set or remove custom dead properties on a collection or resource path."""
        async with self.acquire_connection(write=True) as conn:
            await set_properties_in_tx(
                conn, normalize_path(path), set_props, remove_props
            )

    async def delete_properties(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete custom dead properties on `path` (and descendants if `recursive`)."""
        async with self.acquire_connection(write=True) as conn:
            await delete_properties_in_tx(
                conn, normalize_path(path), recursive=recursive
            )

    async def get_acl(self, path: CollectionPath | ResourcePath | str) -> str | None:
        """Retrieve serialized ACL JSON for `path`, or None if using default ACL."""
        async with self.acquire_connection(write=False) as conn:
            return await get_acl_in_tx(conn, normalize_path(path))

    async def get_acls_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, str]:
        """Retrieve serialized ACL JSON keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_acls_batch_in_tx(conn, [normalize_path(p) for p in paths])

    async def set_acl(
        self, path: CollectionPath | ResourcePath | str, acl_json: str
    ) -> None:
        """Persist serialized ACL JSON for `path`."""
        async with self.acquire_connection(write=True) as conn:
            await set_acl_in_tx(conn, normalize_path(path), acl_json)

    async def delete_acl(
        self,
        path: CollectionPath | ResourcePath | str,
        *,
        recursive: bool = False,
    ) -> None:
        """Delete stored ACL on `path` (and descendants if `recursive`)."""
        async with self.acquire_connection(write=True) as conn:
            await delete_acl_in_tx(conn, normalize_path(path), recursive=recursive)

    async def create_lock(self, lock: NewLock) -> LockRecord:
        """Persist a new lock after expiring stale rows and checking scope conflicts."""
        async with self.acquire_connection(write=True) as conn:
            return await create_lock_in_tx(conn, lock)

    async def get_lock(self, token: str) -> LockRecord | None:
        """Return the active (unexpired) lock matching `token`, or None."""
        async with self.acquire_connection(write=False) as conn:
            return await get_lock_in_tx(conn, token)

    async def get_locks_in_scope(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active direct and ancestor Depth:infinity locks covering `path`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_scope_in_tx(conn, normalize_path(path))

    async def get_locks_in_scope_batch(
        self, paths: Sequence[CollectionPath | ResourcePath | str]
    ) -> dict[str, list[LockRecord]]:
        """Return active covering locks keyed by normalized canonical path."""
        if not paths:
            return {}
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_scope_batch_in_tx(
                conn, [normalize_path(p) for p in paths]
            )

    async def get_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> list[LockRecord]:
        """Return all active locks rooted at or strictly beneath `path`."""
        async with self.acquire_connection(write=False) as conn:
            return await get_locks_in_subtree_in_tx(conn, normalize_path(path))

    async def refresh_lock(
        self,
        token: str,
        target: CollectionPath | ResourcePath | str,
        timeout_seconds: int | None,
    ) -> LockRecord | None:
        """Restart the timeout for `token` if active and covering `target`, else return None."""
        async with self.acquire_connection(write=True) as conn:
            return await refresh_lock_in_tx(
                conn, token, normalize_path(target), timeout_seconds
            )

    async def delete_lock(
        self, token: str, target: CollectionPath | ResourcePath | str
    ) -> bool:
        """Delete `token` if active and covering `target`, returning True if removed."""
        async with self.acquire_connection(write=True) as conn:
            return await delete_lock_in_tx(conn, token, normalize_path(target))

    async def delete_locks_in_subtree(
        self, path: CollectionPath | ResourcePath | str
    ) -> int:
        """Atomically delete all locks rooted at or beneath `path`."""
        async with self.acquire_connection(write=True) as conn:
            return await delete_locks_in_subtree_in_tx(conn, normalize_path(path))
