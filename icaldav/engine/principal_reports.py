"""CalDAV RFC 3744 principal REPORT configuration and facades over `icaldav.webdav.engine`."""

from __future__ import annotations

from icaldav.engine.property_specs import build_caldav_propfind_deps
from icaldav.protocol import CALDAV, CalDavProp
from icaldav.store.principal_types import PrincipalInfo, PrincipalStore
from icaldav.store.types import CalendarStore
from icaldav.webdav.engine.expand import PrincipalReportConfig
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    PrincipalMatchQuery,
    WebDavMultiStatus,
)
from icaldav.webdav.engine.principal_reports import (
    UnsupportedReportError as UnsupportedReportError,
)
from icaldav.webdav.engine.principal_reports import (
    evaluate_acl_principal_prop_set as _evaluate_webdav_acl_principal_prop_set,
)
from icaldav.webdav.engine.principal_reports import (
    evaluate_principal_match as _evaluate_webdav_principal_match,
)
from icaldav.webdav.protocol import DAV, DavProp
from icaldav.webdav.store.principals import WebDavPrincipal
from icaldav.webdav.store.types import PropertyTag

_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_EMAIL_TAG = PropertyTag(DAV, "email")
_CALENDAR_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALENDAR_USER_ADDRESS_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET
)

SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS: tuple[tuple[PropertyTag, str], ...] = (
    (_DISPLAYNAME_TAG, "Display name"),
    (_CALENDAR_USER_ADDRESS_SET_TAG, "Calendar user address"),
)
"""Advertised RFC 3744 §9.5 searchable principal properties and English descriptions."""


def _caldav_searchable_principal_value(
    principal: WebDavPrincipal, prop_tag: PropertyTag
) -> str | None:
    if isinstance(principal, PrincipalInfo) and prop_tag in (
        _EMAIL_TAG,
        _CALENDAR_USER_ADDRESS_SET_TAG,
    ):
        return principal.email or None
    return None


CALDAV_PRINCIPAL_REPORT_CONFIG = PrincipalReportConfig(
    extra_href_set_props=frozenset(
        {_CALENDAR_HOME_SET_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    extra_caller_dependent_principal_props=frozenset(
        {_CALENDAR_HOME_SET_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    searchable_property_descriptions=SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS,
    searchable_props=frozenset(
        {_DISPLAYNAME_TAG, _EMAIL_TAG, _CALENDAR_USER_ADDRESS_SET_TAG}
    ),
    searchable_value_resolver=_caldav_searchable_principal_value,
)


async def evaluate_acl_principal_prop_set(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: AclPrincipalPropSetQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    """Evaluate a CalDAV RFC 3744 §9.2 `DAV:acl-principal-prop-set` REPORT."""
    deps = build_caldav_propfind_deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _evaluate_webdav_acl_principal_prop_set(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
    )


async def evaluate_principal_match(
    store: CalendarStore,
    principal_store: PrincipalStore,
    query: PrincipalMatchQuery,
    *,
    owner_href: str | None = None,
    max_resource_size: int | None = None,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
) -> WebDavMultiStatus:
    """Evaluate a CalDAV RFC 3744 §9.3 `DAV:principal-match` REPORT."""
    deps = build_caldav_propfind_deps(
        store,
        principal_store,
        owner_href=owner_href,
        max_resource_size=max_resource_size,
    )
    return await _evaluate_webdav_principal_match(
        deps,
        query,
        origin=origin,
        base_path=base_path,
        config=CALDAV_PRINCIPAL_REPORT_CONFIG,
    )
