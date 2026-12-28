"""Shared immutable server context passed to CalDAV extension handlers."""

from __future__ import annotations

from dataclasses import dataclass, field

from icaldav.engine.freebusy import MAX_FREE_BUSY_INSTANCES
from icaldav.engine.limits import CalendarLimits
from icaldav.store.types import CalendarStore, PrincipalStore
from icaldav.webdav.engine.paths import normalize_base_path
from icaldav.xml.report import DEFAULT_MAX_MULTIGET_HREFS

DEFAULT_MAX_RESOURCE_SIZE = 10 * 1024 * 1024  # 10 MiB (RFC 4791 §5.2.5)


@dataclass(frozen=True)
class ServerContext:
    """Shared CalDAV dependencies constructed once per `CalDavRouter` instance."""

    store: CalendarStore
    principal_store: PrincipalStore
    max_resource_size: int | None = DEFAULT_MAX_RESOURCE_SIZE
    calendar_limits: CalendarLimits = field(default_factory=CalendarLimits)
    max_multiget_hrefs: int | None = DEFAULT_MAX_MULTIGET_HREFS
    max_free_busy_instances: int = MAX_FREE_BUSY_INSTANCES
    owner_href: str | None = None
    default_user: str | None = None
    base_path: str = ""
    timezone_service_urls: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "base_path", normalize_base_path(self.base_path))
