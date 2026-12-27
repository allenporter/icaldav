"""Async post-commit mutation observer contract and dispatch helpers."""

from __future__ import annotations

import logging
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass

from icaldav.webdav.store.protocols import WebDavStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    ResourceMeta,
    ResourcePath,
)

_LOGGER = logging.getLogger(__name__)


class MutationObserver:
    """Async observer for committed WebDAV/CalDAV server mutations.

    Subclass and override only the hooks you need, then pass instances via
    `observers=[...]` to `WebDavRouter`, `CalDavRouter`, or `create_app` (the
    sequence is snapshotted into a tuple during construction).

    Hooks cover `PUT` (including identical-byte overwrites), `DELETE`, `MKCOL`,
    `MKCALENDAR`, `COPY`, `MOVE` (source delete emitted before destination
    creation), and unmapped `LOCK` creation (`WebDavRouter` / custom policies).
    Event payloads are snapshotted inside the write lock/transaction and
    awaited inline per event in registration order after the transaction exits
    and `write_lock` is released. `Exception` subclasses are logged and
    isolated; `BaseException` propagates. Paths are always canonical
    (`base_path`-stripped). See `guides/server.md` for full lifecycle details
    (including non-2PC external sidecar limits and subtree deletion semantics).
    """

    async def on_resource_put(
        self,
        path: ResourcePath,
        meta: ResourceMeta,
        *,
        created: bool,
    ) -> None:
        """Called after a resource is created or replaced (`PUT`, `COPY`, `MOVE`, or unmapped `LOCK`)."""

    async def on_resource_delete(self, path: ResourcePath) -> None:
        """Called after a resource is removed (`DELETE`, `MOVE`, or cross-kind overwrite)."""

    async def on_collection_created(
        self,
        path: CollectionPath,
        meta: CollectionMeta,
    ) -> None:
        """Called after a collection is created (`MKCOL`, `MKCALENDAR`, `COPY`, or `MOVE`)."""

    async def on_collection_deleted(self, path: CollectionPath) -> None:
        """Called after a collection is removed (`DELETE`, `MOVE`, or overwrite)."""


@dataclass(frozen=True)
class _ResourcePut:
    path: ResourcePath
    meta: ResourceMeta
    created: bool


@dataclass(frozen=True)
class _ResourceDelete:
    path: ResourcePath


@dataclass(frozen=True)
class _CollectionCreated:
    path: CollectionPath
    meta: CollectionMeta


@dataclass(frozen=True)
class _CollectionDeleted:
    path: CollectionPath


type MutationEvent = (
    _ResourcePut | _ResourceDelete | _CollectionCreated | _CollectionDeleted
)
type MutationBatch = tuple[MutationEvent, ...]


async def _dispatch_event(observer: MutationObserver, event: MutationEvent) -> None:
    if isinstance(event, _ResourcePut):
        await observer.on_resource_put(event.path, event.meta, created=event.created)
    elif isinstance(event, _ResourceDelete):
        await observer.on_resource_delete(event.path)
    elif isinstance(event, _CollectionCreated):
        await observer.on_collection_created(event.path, event.meta)
    else:
        await observer.on_collection_deleted(event.path)


async def emit_mutations(
    observers: Sequence[MutationObserver],
    events: Sequence[MutationEvent],
) -> None:
    """Deliver committed `events` to each observer with per-listener exception isolation."""
    if not observers or not events:
        return
    for event in events:
        for observer in observers:
            try:
                await _dispatch_event(observer, event)
            except Exception:
                _LOGGER.exception(
                    "Mutation observer %s failed handling %s for %s",
                    type(observer).__name__,
                    type(event).__name__,
                    event.path,
                )


class MutationRecorder:
    """Collects committed mutation events inside `locked_mutation` for post-lock delivery."""

    def __init__(self) -> None:
        self._events: list[MutationEvent] = []

    @property
    def events(self) -> tuple[MutationEvent, ...]:
        """Return recorded mutation events as an immutable snapshot."""
        return tuple(self._events)

    def resource_put(
        self, path: ResourcePath, meta: ResourceMeta, *, created: bool
    ) -> None:
        """Record a committed resource creation or replacement."""
        self._events.append(_ResourcePut(path, meta, created))

    def resource_delete(self, path: ResourcePath) -> None:
        """Record a committed resource deletion."""
        self._events.append(_ResourceDelete(path))

    def collection_created(self, path: CollectionPath, meta: CollectionMeta) -> None:
        """Record a committed collection creation."""
        self._events.append(_CollectionCreated(path, meta))

    def collection_deleted(self, path: CollectionPath) -> None:
        """Record a committed collection deletion."""
        self._events.append(_CollectionDeleted(path))

    def extend(self, events: Sequence[MutationEvent]) -> None:
        """Append a pre-snapshotted batch of mutation events."""
        self._events.extend(events)


async def snapshot_resource_copymove_events(
    store: WebDavStore,
    src_path: ResourcePath,
    dst_path: ResourcePath,
    *,
    deleted_collection: CollectionPath | None,
    overwritten: bool,
    is_move: bool,
) -> MutationBatch:
    """Snapshot resource `COPY`/`MOVE` mutation events while inside the write transaction."""
    events: list[MutationEvent] = []
    if deleted_collection is not None:
        events.append(_CollectionDeleted(deleted_collection))
    if is_move:
        events.append(_ResourceDelete(src_path))
    dst_meta = await store.get_resource_meta(dst_path)
    if dst_meta is not None:
        events.append(_ResourcePut(dst_path, dst_meta, created=not overwritten))
    return tuple(events)


async def _append_subtree_created_events(
    store: WebDavStore,
    root: CollectionPath,
    events: list[MutationEvent],
) -> None:
    queue: deque[CollectionPath] = deque((root,))
    while queue:
        current = queue.popleft()
        for child in await store.list_children(current):
            if isinstance(child, CollectionMeta):
                events.append(_CollectionCreated(child.path, child))
                queue.append(child.path)
            else:
                events.append(_ResourcePut(child.path, child, created=True))


async def snapshot_collection_copymove_events(
    store: WebDavStore,
    src_coll: CollectionPath,
    dst_coll: CollectionPath,
    *,
    deleted_resource: ResourcePath | None,
    overwritten: bool,
    include_descendants: bool,
    is_move: bool,
) -> MutationBatch:
    """Snapshot collection `COPY`/`MOVE` mutation events while inside the write transaction."""
    events: list[MutationEvent] = []
    if deleted_resource is not None:
        events.append(_ResourceDelete(deleted_resource))
    if overwritten:
        events.append(_CollectionDeleted(dst_coll))
    if is_move:
        events.append(_CollectionDeleted(src_coll))
    dst_meta = await store.get_collection_meta(dst_coll)
    if dst_meta is not None:
        events.append(_CollectionCreated(dst_coll, dst_meta))
        if include_descendants:
            await _append_subtree_created_events(store, dst_coll, events)
    return tuple(events)
