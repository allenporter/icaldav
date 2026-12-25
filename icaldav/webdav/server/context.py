"""Shared immutable context and deadlock-free path locks for `WebDavRouter`."""

from __future__ import annotations

import asyncio
import weakref
from collections.abc import AsyncGenerator, Mapping
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from icaldav.webdav.engine.principals import WebDavPrincipalStore
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import CollectionPath, PropertyTag, ResourcePath

if TYPE_CHECKING:
    from icaldav.webdav.server.policy import WebDavExtensions, WebDavPolicy

DEFAULT_MAX_RESOURCE_SIZE = 10 * 1024 * 1024  # 10 MiB


class PathLockManager:
    """Deadlock-free per-path asyncio lock manager acquired in sorted canonical order."""

    def __init__(self) -> None:
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )

    @asynccontextmanager
    async def lock(
        self, *paths: CollectionPath | ResourcePath | str
    ) -> AsyncGenerator[None]:
        """Acquire exclusive locks on all given paths in canonical sorted order."""
        keys = sorted(
            {
                p.canonical
                if isinstance(p, (CollectionPath, ResourcePath))
                else (p.rstrip("/") or "/")
                for p in paths
            }
        )
        acquired: list[asyncio.Lock] = []
        for key in keys:
            lock = self._locks.get(key)
            if lock is None:
                lock = asyncio.Lock()
                self._locks[key] = lock
            acquired.append(lock)
        async with AsyncExitStack() as stack:
            for lock in acquired:
                await stack.enter_async_context(lock)
            yield


@dataclass(frozen=True)
class WebDavContext:
    """Shared dependencies constructed once per `WebDavRouter` instance."""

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
    locks: PathLockManager = field(default_factory=PathLockManager)
