"""Intermediate Representation (IR) domain models for WebDAV operations.

RFC References:
    - RFC 4918: WebDAV Core
    - RFC 3744: WebDAV Access Control Protocol
    - RFC 3253: Versioning Extensions to WebDAV (`expand-property`)
    - RFC 6578: Collection Synchronization
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum

from icaldav.webdav.engine.acl import AccessControlEntry, SupportedPrivilege
from icaldav.webdav.store.types import LockRecord, PropertyTag


class SpecialPropertyValue(Enum):
    """Non-string marker values for 200-OK properties distinct from empty strings and 404 None."""

    UNAUTHENTICATED = "unauthenticated"
    """Represents `<DAV:unauthenticated/>` inside `<DAV:current-user-principal>` (RFC 5397 §3)."""

    EMPTY_HREF = "empty_href"
    """Represents an empty optional-href property such as `<DAV:owner/>` or `<DAV:group/>`."""

    NAME_ONLY = "name_only"
    """Represents a 200 OK property name with no value for `<DAV:propname/>` (RFC 4918 §9.1)."""


type BasePropertyValue = (
    str
    | int
    | SpecialPropertyValue
    | Sequence[str]
    | Sequence[tuple[str, str]]
    | Sequence[LockRecord]
    | Sequence[PropertyTag]
    | Sequence[SupportedPrivilege]
    | Sequence[AccessControlEntry]
)

type PropertyValue = BasePropertyValue | ExpandedPropertyValue


@dataclass(frozen=True)
class ExpandedPropertyValue:
    """Resolved property value whose leaf `<DAV:href>` elements map to sub-responses."""

    raw_value: BasePropertyValue
    expanded_hrefs: Mapping[str, WebDavResourceStatus]


class PropfindMode(StrEnum):
    """Selection mode for a WebDAV PROPFIND request (RFC 4918 §9.1, §14.20)."""

    ALLPROP = "allprop"
    PROPNAME = "propname"
    PROP = "prop"


@dataclass(frozen=True)
class PropfindRequest:
    """Parsed `<DAV:propfind>` request body (RFC 4918 §9.1, §14.20).

    `props` holds `<DAV:prop>` names in `PROP` mode, `<DAV:include>` names in
    `ALLPROP` mode, and must be empty in `PROPNAME` mode.
    """

    mode: PropfindMode
    props: tuple[PropertyTag, ...] = ()

    def __post_init__(self) -> None:
        if self.mode == PropfindMode.PROPNAME and self.props:
            raise ValueError("DAV:propname requests cannot include property names")


@dataclass(frozen=True)
class PropfindQuery:
    """Parsed, transport-agnostic representation of a PROPFIND request.

    RFC Reference:
        - RFC 4918 Section 9.1: PROPFIND Method.
    """

    href: str
    depth: int
    request: PropfindRequest
    user_id: str | None


@dataclass(frozen=True)
class SearchCriteria:
    """Search criterion mapping a qualified property tag to a match term."""

    prop_tag: PropertyTag
    match: str


@dataclass(frozen=True)
class PrincipalSearchQuery:
    """Parsed, transport-agnostic representation of a principal-property-search REPORT.

    RFC Reference:
        - RFC 3744 Section 9.4: principal-property-search REPORT.
    """

    criteria: list[SearchCriteria]
    props: Sequence[PropertyTag] | None = None
    user_id: str | None = None
    href: str = "/"
    apply_to_principal_collection_set: bool = False


@dataclass(frozen=True)
class AclPrincipalPropSetQuery:
    """Parsed representation of an RFC 3744 §9.2 `DAV:acl-principal-prop-set` REPORT."""

    href: str
    props: tuple[PropertyTag, ...] | None
    user_id: str | None


@dataclass(frozen=True)
class PrincipalMatchQuery:
    """Parsed representation of an RFC 3744 §9.3 `DAV:principal-match` REPORT."""

    href: str
    self_match: bool
    principal_property: PropertyTag | None
    props: tuple[PropertyTag, ...] | None
    user_id: str | None


@dataclass(frozen=True)
class PropertyExpandSpec:
    """Single `<DAV:property>` node inside a `DAV:expand-property` request (RFC 3253 §3.8)."""

    tag: PropertyTag
    children: tuple[PropertyExpandSpec, ...] = ()


@dataclass(frozen=True)
class ExpandPropertyQuery:
    """Parsed, transport-agnostic representation of a `DAV:expand-property` REPORT (RFC 3253 §3.8)."""

    href: str
    depth: int
    properties: tuple[PropertyExpandSpec, ...]
    user_id: str | None


@dataclass(frozen=True)
class PropstatBlock:
    """Domain model capturing a single WebDAV property status group.

    RFC Reference:
        - RFC 4918 Section 14.22: DAV:propstat Element.
    """

    status_code: int
    properties: Mapping[PropertyTag, PropertyValue | None] = field(default_factory=dict)


@dataclass(frozen=True)
class WebDavResourceStatus:
    """Domain model representing a single resource status response block.

    RFC Reference:
        - RFC 4918 Section 14.24: DAV:response Element.
    """

    href: str
    propstats: list[PropstatBlock] = field(default_factory=list)
    status_code: int | None = None
    error_condition: tuple[str, str] | None = None

    def __post_init__(self) -> None:
        if self.status_code is not None and self.propstats:
            raise ValueError(
                "WebDavResourceStatus cannot combine direct status_code with propstats"
            )
        if self.error_condition is not None and self.status_code is None:
            raise ValueError(
                "WebDavResourceStatus error_condition requires a direct status_code"
            )


@dataclass(frozen=True)
class WebDavSyncQuery:
    """Parsed, transport-agnostic RFC 6578 `<DAV:sync-collection>` REPORT request."""

    sync_token: str
    sync_level: str
    props: tuple[PropertyTag, ...]
    limit: int | None = None


@dataclass(frozen=True)
class WebDavMultiStatus:
    """Domain model capturing a complete multi-resource status response.

    RFC Reference:
        - RFC 4918 Section 13: Multi-Status Response.
        - RFC 6578 Section 6.4: Optional trailing DAV:sync-token.
    """

    responses: list[WebDavResourceStatus] = field(default_factory=list)
    sync_token: str | None = None
