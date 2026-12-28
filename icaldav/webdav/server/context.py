"""Shared immutable context and router-level write serialization for `WebDavRouter`."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from icaldav.webdav.engine.paths import normalize_base_path
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.server.observers import (
    MutationObserver,
    MutationRecorder,
    emit_mutations,
)
from icaldav.webdav.store.principals import WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    TransactionalStore,
    WebDavStore,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

if TYPE_CHECKING:
    from icaldav.webdav.server.policy import WebDavExtensions, WebDavPolicy

DEFAULT_MAX_RESOURCE_SIZE = 10 * 1024 * 1024  # 10 MiB


@dataclass(frozen=True)
class WebDavContext:
    """Shared dependencies constructed once per `WebDavRouter` instance.

    Concurrency & sidecar failure semantics:
        - All mutating check-then-write sequences (`PUT`, `DELETE`, `MKCOL`,
          `COPY`, `MOVE`, `PROPPATCH`, `LOCK`, `UNLOCK`, `ACL`) enter
          `locked_transaction(write=True)`, which acquires `write_lock`
          (preventing in-process ancestor/descendant hierarchy races such as
          `DELETE /a` racing `PUT /a/b.txt`) and, when `store` implements
          `TransactionalStore` with no external sidecars, opens
          `store.transaction(write=True)` (serializing separate router
          instances or processes sharing a database file). Root
          `MKCOL`/`DELETE` rejections and reserved `COPY`/`MOVE` rejections do
          not enter `write=True`, and `GET`, `HEAD`, `PROPFIND`, and `REPORT`
          reads remain lock-free.
        - Optional sidecars (`property_store`, `lock_store`, `acl_store`,
          `sync_store`) are independent protocols from `store`, so there is no
          cross-store two-phase commit: base-store writes commit before sidecar
          updates, and failures during unmapped `LOCK` creation explicitly roll
          back the newly created empty resource.
    """

    store: WebDavStore
    policy: WebDavPolicy
    extensions: WebDavExtensions
    property_specs: Mapping[PropertyTag, PropertySpec]
    property_store: PropertyStore | None = None
    lock_store: LockStore | None = None
    acl_store: AclStore | None = None
    sync_store: SyncStore | None = None
    principal_store: WebDavPrincipalStore | None = None
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE
    owner_href: str | None = None
    default_user: str | None = None
    reserved_prefixes: tuple[str, ...] = ()
    allow_root_resources: bool = True
    base_path: str = ""
    observers: tuple[MutationObserver, ...] = ()
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_path", normalize_base_path(self.base_path))

    @asynccontextmanager
    async def locked_transaction(self, *, write: bool) -> AsyncGenerator[None]:
        """Acquire `write_lock` and, for unified transactional stores, a DB transaction.

        Skips opening `store.transaction(...)` when external sidecars are wired
        so separate sidecars sharing a database file without `base=` cannot
        self-deadlock on SQLite's single writer lock, and uninitialized
        `base=store` sidecars cannot hit read-only init errors or
        `_schema_lock` inversion.
        """
        unified_tx = (
            isinstance(self.store, TransactionalStore)
            and self.external_property_store is None
            and self.external_acl_store is None
            and self.external_lock_store is None
            and self.external_sync_store is None
        )
        async with self.write_lock:
            tx = self.store.transaction(write=write) if unified_tx else nullcontext()
            async with tx:
                yield

    @asynccontextmanager
    async def locked_mutation(self) -> AsyncGenerator[MutationRecorder]:
        """Acquire `locked_transaction(write=True)` and emit recorded mutations after release.

        Events recorded inside the block are delivered to `self.observers` only
        after the write transaction commits and `write_lock` is released; raised
        exceptions skip observer delivery.
        """
        recorder = MutationRecorder()
        async with self.locked_transaction(write=True):
            yield recorder
        if self.observers and (events := recorder.events):
            await emit_mutations(self.observers, events)

    @property
    def external_property_store(self) -> PropertyStore | None:
        """Return `property_store` only when it is separate from `store`."""
        return None if self.property_store is self.store else self.property_store

    @property
    def external_acl_store(self) -> AclStore | None:
        """Return `acl_store` only when it is separate from `store`."""
        return None if self.acl_store is self.store else self.acl_store

    @property
    def external_lock_store(self) -> LockStore | None:
        """Return `lock_store` only when it is separate from `store`."""
        return None if self.lock_store is self.store else self.lock_store

    @property
    def external_sync_store(self) -> SyncStore | None:
        """Return `sync_store` only when it is separate from `store`."""
        return None if self.sync_store is self.store else self.sync_store

    async def sync_record_change(self, path: ResourcePath, *, deleted: bool) -> None:
        """Record a resource upsert or deletion in `external_sync_store`, if separate."""
        if self.external_sync_store is not None:
            await self.external_sync_store.record_change(
                path.collection_path, path, deleted=deleted
            )

    async def sync_init_collection(self, coll: CollectionPath) -> None:
        """Initialize sync state for `coll` in `external_sync_store`, if separate."""
        if self.external_sync_store is not None:
            await self.external_sync_store.init_collection(coll)

    async def sync_delete_collection(self, coll: CollectionPath) -> None:
        """Delete sync state for `coll` in `external_sync_store`, if separate."""
        if self.external_sync_store is not None:
            await self.external_sync_store.delete_collection_sync(coll)
