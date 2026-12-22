"""Shared immutable server context passed to all CalDAV HTTP handlers."""

from dataclasses import dataclass

from icaldav.store.principal import PrincipalStore
from icaldav.store.types import LocalStore
from icaldav.xml.namespaces import DEFAULT_MAX_RESOURCE_SIZE


@dataclass(frozen=True)
class ServerContext:
    """Shared dependencies constructed once per CalDavRouter instance."""

    store: LocalStore
    principal_store: PrincipalStore
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE
