"""CalDAV PROPFIND XML extensions layered over `icaldav.webdav.xml.propfind`."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from typing import Any

from icaldav.protocol import (
    CALDAV,
    CALSERVER,
    CalDavAttr,
    CalDavProp,
    CalDavTag,
    CalServerProp,
)
from icaldav.webdav.engine.models import WebDavMultiStatus
from icaldav.webdav.protocol import DAV, DavProp, DavTag
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.dom import Ns, el, href_el
from icaldav.webdav.xml.multistatus import RawPropstat, parse_multistatus
from icaldav.webdav.xml.namespaces import DAV_HREF
from icaldav.webdav.xml.propfind import (
    PropfindItem as WebDavPropfindItem,
)
from icaldav.webdav.xml.propfind import (
    Propstat,
    build_resourcetype_element,
    extract_hrefs,
)
from icaldav.webdav.xml.propfind import (
    build_propfind_response_xml as _build_webdav_propfind_response_xml,
)
from icaldav.xml.proppatch import build_supported_calendar_component_set_element

_D = Ns(DAV)
_C = Ns(CALDAV)
_CS = Ns(CALSERVER)

_DAV_RESOURCETYPE_TAG = PropertyTag(DAV, DavProp.RESOURCETYPE)
_DAV_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)
_DAV_COLLECTION_TAG = PropertyTag(DAV, DavTag.COLLECTION)
_CALDAV_CALENDAR_TAG = PropertyTag(CALDAV, CalDavTag.CALENDAR)
_DAV_CURRENT_USER_PRINCIPAL_TAG = PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL)
_CALDAV_HOME_SET_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_HOME_SET)
_CALDAV_TIMEZONE_SERVICE_SET_TAG = PropertyTag(CALDAV, CalDavProp.TIMEZONE_SERVICE_SET)
_CALDAV_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALDAV_MIN_DATE_TIME_TAG = PropertyTag(CALDAV, CalDavProp.MIN_DATE_TIME)
_CALDAV_MAX_DATE_TIME_TAG = PropertyTag(CALDAV, CalDavProp.MAX_DATE_TIME)
_CALDAV_MAX_INSTANCES_TAG = PropertyTag(CALDAV, CalDavProp.MAX_INSTANCES)
_CALDAV_MAX_ATTENDEES_TAG = PropertyTag(CALDAV, CalDavProp.MAX_ATTENDEES_PER_INSTANCE)
_TEXT_LIMIT_PROP_TAGS = {
    _C(CalDavProp.MIN_DATE_TIME): _CALDAV_MIN_DATE_TIME_TAG,
    _C(CalDavProp.MAX_DATE_TIME): _CALDAV_MAX_DATE_TIME_TAG,
    _C(CalDavProp.MAX_INSTANCES): _CALDAV_MAX_INSTANCES_TAG,
    _C(CalDavProp.MAX_ATTENDEES_PER_INSTANCE): _CALDAV_MAX_ATTENDEES_TAG,
}
_UTC_DATETIME_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z")


def _parse_utc_limit(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not _UTC_DATETIME_RE.fullmatch(raw):
        return None
    try:
        return datetime.strptime(raw, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _parse_positive_int_limit(raw: Any) -> int | None:
    if not isinstance(raw, str) or not raw.isascii() or not raw.isdigit():
        return None
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value > 0 else None


CALDAV_HREF_SET_PROPS = frozenset(
    {
        _C(CalDavProp.CALENDAR_HOME_SET),
        _C(CalDavProp.CALENDAR_USER_ADDRESS_SET),
        _C(CalDavProp.TIMEZONE_SERVICE_SET),
    }
)


@dataclass
class PropfindItem(WebDavPropfindItem):
    """Represents a single `<DAV:response>` element with CalDAV helpers."""

    @property
    def is_calendar(self) -> bool:
        """Return True if any 200 propstat identifies this resource as a CalDAV calendar."""
        return any(
            ps.status_code == 200
            and _CALDAV_CALENDAR_TAG in ps.properties.get(_DAV_RESOURCETYPE_TAG, ())
            for ps in self.propstats
        )

    @property
    def min_date_time(self) -> datetime | None:
        """Return parsed UTC `CALDAV:min-date-time` if present and valid in a 200 propstat."""
        return _parse_utc_limit(self._first_ok_prop(_CALDAV_MIN_DATE_TIME_TAG))

    @property
    def max_date_time(self) -> datetime | None:
        """Return parsed UTC `CALDAV:max-date-time` if present and valid in a 200 propstat."""
        return _parse_utc_limit(self._first_ok_prop(_CALDAV_MAX_DATE_TIME_TAG))

    @property
    def max_instances(self) -> int | None:
        """Return parsed positive `CALDAV:max-instances` if present and valid in a 200 propstat."""
        return _parse_positive_int_limit(self._first_ok_prop(_CALDAV_MAX_INSTANCES_TAG))

    @property
    def max_attendees_per_instance(self) -> int | None:
        """Return parsed positive `CALDAV:max-attendees-per-instance` if present and valid."""
        return _parse_positive_int_limit(self._first_ok_prop(_CALDAV_MAX_ATTENDEES_TAG))


def _build_caldav_property(
    name: str, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    if name in (CalDavProp.CALENDAR_HOME_SET, CalDavProp.CALENDAR_USER_ADDRESS_SET):
        return el(_C(name), href_el(val, base_path=base_path))
    if name == CalDavProp.TIMEZONE_SERVICE_SET:
        return el(
            _C(CalDavProp.TIMEZONE_SERVICE_SET),
            *(el(DAV_HREF, text=href) for href in val),
        )
    if name == CalDavProp.CALENDAR_TIMEZONE_ID:
        return el(_C(CalDavProp.CALENDAR_TIMEZONE_ID), text=str(val))
    if name == CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET:
        return build_supported_calendar_component_set_element(val)
    if name == CalDavProp.SUPPORTED_CALENDAR_DATA:
        return el(
            _C(CalDavProp.SUPPORTED_CALENDAR_DATA),
            *(
                el(
                    _C(CalDavProp.CALENDAR_DATA),
                    attrib={
                        CalDavAttr.CONTENT_TYPE: content_type,
                        CalDavAttr.VERSION: version,
                    },
                )
                for content_type, version in val
            ),
        )
    if name in (
        CalDavProp.MAX_RESOURCE_SIZE,
        CalDavProp.MIN_DATE_TIME,
        CalDavProp.MAX_DATE_TIME,
        CalDavProp.MAX_INSTANCES,
        CalDavProp.MAX_ATTENDEES_PER_INSTANCE,
    ):
        return el(_C(name), text=str(val))
    if name == CalDavProp.SUPPORTED_COLLATION_SET:
        return el(
            _C(CalDavProp.SUPPORTED_COLLATION_SET),
            *(el(_C(CalDavTag.SUPPORTED_COLLATION), text=c) for c in val),
        )
    return None


def build_caldav_extension_property(
    tag: PropertyTag, val: Any, *, base_path: str = ""
) -> ET.Element | None:
    """Build XML elements for `CALDAV:` and `CALSERVER:` properties (and calendar resourcetype)."""
    if tag == _DAV_RESOURCETYPE_TAG:
        return build_resourcetype_element(
            val, extra_types={CalDavTag.CALENDAR: _C(CalDavTag.CALENDAR)}
        )
    if tag.namespace == CALDAV:
        return _build_caldav_property(tag.name, val, base_path=base_path)
    if tag.namespace == CALSERVER and tag.name == CalServerProp.GETCTAG:
        return el(_CS(CalServerProp.GETCTAG), text=val)
    return None


def build_propfind_response_xml(
    multistatus: WebDavMultiStatus, *, base_path: str = ""
) -> bytes:
    """Build a `<DAV:multistatus>` XML response body including CalDAV properties."""
    builder = (
        partial(build_caldav_extension_property, base_path=base_path)
        if base_path
        else build_caldav_extension_property
    )
    return _build_webdav_propfind_response_xml(
        multistatus, extra_property_builder=builder, base_path=base_path
    )


def _parse_strict_current_user_principal(prop: ET.Element) -> str:
    """Parse `<DAV:current-user-principal>` per RFC 5397 §3 (`unauthenticated | href`)."""
    if len(prop) != 1:
        raise ValueError(
            "DAV:current-user-principal must contain exactly one child element"
        )
    child = prop[0]
    if child.tag == _D(DavTag.UNAUTHENTICATED) and len(child) == 0:
        return ""
    if (
        child.tag == DAV_HREF
        and len(child) == 0
        and child.text
        and (href := child.text.strip())
    ):
        return href
    raise ValueError(f"Invalid DAV:current-user-principal child element: {child.tag!r}")


def _parse_strict_discovery_prop(prop: ET.Element) -> tuple[PropertyTag, Any] | None:
    if prop.tag == _D(DavProp.RESOURCETYPE):
        tags = [
            t
            for c in prop
            for tag, t in (
                (_D(DavTag.COLLECTION), _DAV_COLLECTION_TAG),
                (_C(CalDavTag.CALENDAR), _CALDAV_CALENDAR_TAG),
            )
            if c.tag == tag
        ]
        return (_DAV_RESOURCETYPE_TAG, list(dict.fromkeys(tags)))
    if prop.tag == _D(DavProp.CURRENT_USER_PRINCIPAL):
        return (
            _DAV_CURRENT_USER_PRINCIPAL_TAG,
            _parse_strict_current_user_principal(prop),
        )
    if prop.tag == _C(CalDavProp.CALENDAR_HOME_SET):
        return (_CALDAV_HOME_SET_TAG, extract_hrefs(prop))
    if prop.tag == _C(CalDavProp.TIMEZONE_SERVICE_SET):
        return (_CALDAV_TIMEZONE_SERVICE_SET_TAG, extract_hrefs(prop))
    if prop.tag == _D(DavProp.DISPLAYNAME):
        return (
            _DAV_DISPLAYNAME_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    if prop.tag == _C(CalDavProp.CALENDAR_DESCRIPTION):
        return (
            _CALDAV_DESCRIPTION_TAG,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    if (limit_tag := _TEXT_LIMIT_PROP_TAGS.get(prop.tag)) is not None:
        return (
            limit_tag,
            prop.text.strip() if len(prop) == 0 and prop.text else "",
        )
    return None


def _parse_strict_discovery_propstat(ps: RawPropstat) -> Propstat:
    status_code = ps.status_code(default=0)
    if status_code != 200:
        return Propstat(status_code=status_code, properties={})
    parsed_props: dict[PropertyTag, Any] = {}
    seen_tags: set[str] = set()
    for prop_elem in ps.props:
        for prop in prop_elem:
            entry = _parse_strict_discovery_prop(prop)
            if entry is None:
                continue
            if prop.tag in seen_tags:
                raise ValueError(f"Duplicate property {prop.tag} in DAV:prop")
            seen_tags.add(prop.tag)
            parsed_props[entry[0]] = entry[1]
    return Propstat(status_code=status_code, properties=parsed_props)


def parse_discovery_multistatus_xml(xml_bytes: bytes) -> list[PropfindItem]:
    """Strictly parse a `<DAV:multistatus>` response using Clark-notation matching.

    Rejects empty, malformed, or wrong-root XML, ignores non-standard-namespace
    elements, requires exactly one valid `<DAV:status>` per `<DAV:propstat>`
    (defaulting to 0 rather than 200), and enforces RFC 5397 §3 cardinality on
    `<DAV:current-user-principal>`.

    Raises:
        ValueError: If XML is empty, unsafe, malformed, has a non-`DAV:multistatus` root,
            contains duplicate discovery properties in a `<DAV:prop>`, or has an invalid
            `<DAV:current-user-principal>` value.
    """
    ms = parse_multistatus(xml_bytes)
    return [
        PropfindItem(
            href=resp.href,
            propstats=[_parse_strict_discovery_propstat(ps) for ps in resp.propstats],
        )
        for resp in ms.responses
        if resp.href
    ]
