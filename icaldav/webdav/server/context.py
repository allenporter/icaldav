"""Shared immutable context and router-level write serialization for `WebDavRouter`."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from icaldav.webdav.engine.paths import normalize_base_path
from icaldav.webdav.engine.property_specs import PropertySpec
from icaldav.webdav.store.principals import WebDavPrincipalStore
from icaldav.webdav.store.protocols import (
    AclStore,
    LockStore,
    PropertyStore,
    SyncStore,
    WebDavStore,
)
from icaldav.webdav.store.types import PropertyTag

if TYPE_CHECKING:
    from icaldav.webdav.server.policy import WebDavExtensions, WebDavPolicy

DEFAULT_MAX_RESOURCE_SIZE = 10 * 1024 * 1024  # 10 MiB


@dataclass(frozen=True)
class WebDavContext:
    """Shared dependencies constructed once per `WebDavRouter` instance.

    Concurrency & sidecar failure semantics:
        - All mutating check-then-write sequences (`PUT`, `DELETE`, `MKCOL`,
          `COPY`, `MOVE`, `PROPPATCH`, `LOCK`, `UNLOCK`, `ACL`) acquire
          `write_lock`, preventing ancestor/descendant hierarchy races (such as
          `DELETE /a` racing `PUT /a/b.txt`) without deadlocks, while keeping
          `GET`, `HEAD`, `PROPFIND`, and `REPORT` reads lock-free.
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
    base_path: str = ""
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_path", normalize_base_path(self.base_path))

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
