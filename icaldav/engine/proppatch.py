"""Domain validation for WebDAV PROPPATCH and CalDAV MKCALENDAR properties.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4791 Section 5.2.1: CALDAV:calendar-description Property.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 5.3.1: Creating Calendar Collections (MKCALENDAR).
"""

from icaldav.engine.validation import validate_calendar_timezone
from icaldav.store.types import PropertyTag
from icaldav.xml.codec import extract_plain_text_property_value
from icaldav.xml.namespaces import (
    CALDAV,
    CALSERVER,
    DAV,
    CalDavProp,
    CalServerProp,
    DavProp,
)

PROTECTED_PROPERTIES: frozenset[tuple[str, str]] = frozenset(
    {
        (DAV, DavProp.RESOURCETYPE),
        (DAV, DavProp.GETETAG),
        (DAV, DavProp.CURRENT_USER_PRINCIPAL),
        (DAV, DavProp.PRINCIPAL_URL),
        (DAV, DavProp.OWNER),
        (DAV, DavProp.GROUP),
        (DAV, DavProp.SUPPORTED_PRIVILEGE_SET),
        (DAV, DavProp.CURRENT_USER_PRIVILEGE_SET),
        (DAV, DavProp.ACL),
        (DAV, DavProp.ACL_RESTRICTIONS),
        (DAV, DavProp.INHERITED_ACL_SET),
        (DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        (DAV, DavProp.SUPPORTED_REPORT_SET),
        (DAV, DavProp.SYNC_TOKEN),
        (DAV, DavProp.SUPPORTEDLOCK),
        (DAV, DavProp.LOCKDISCOVERY),
        (CALDAV, CalDavProp.CALENDAR_HOME_SET),
        (CALDAV, CalDavProp.CALENDAR_USER_ADDRESS_SET),
        (CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET),
        (CALDAV, CalDavProp.MAX_RESOURCE_SIZE),
        (CALSERVER, CalServerProp.GETCTAG),
    }
)

COLLECTION_ONLY_CALDAV_PROPERTIES: frozenset[tuple[str, str]] = frozenset(
    {
        (CALDAV, CalDavProp.CALENDAR_DESCRIPTION),
        (CALDAV, CalDavProp.CALENDAR_TIMEZONE),
    }
)

_CALENDAR_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALENDAR_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)


def validate_proppatch_properties(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
    *,
    extra_protected: frozenset[tuple[str, str]] | None = None,
) -> tuple[list[PropertyTag], dict[PropertyTag, int]]:
    """Validate requested properties against protected live properties."""
    protected = (
        PROTECTED_PROPERTIES | extra_protected
        if extra_protected
        else PROTECTED_PROPERTIES
    )
    failed_props: dict[PropertyTag, int] = {}
    ok_props: list[PropertyTag] = []

    for tag in list(set_props.keys()) + remove_props:
        if (tag.namespace, tag.name) in protected:
            failed_props[tag] = 403
        else:
            ok_props.append(tag)

    return ok_props, failed_props


def _is_valid_calendar_description(raw_value: str) -> bool:
    """Return True iff raw property payload is valid plain text for calendar-description."""
    try:
        extract_plain_text_property_value(raw_value)
    except ValueError:
        return False
    return True


def _is_valid_calendar_timezone(raw_value: str) -> bool:
    """Return True iff raw property payload is a valid VTIMEZONE calendar-timezone."""
    try:
        tz_text = extract_plain_text_property_value(raw_value)
    except ValueError:
        return False
    return validate_calendar_timezone(tz_text) is None


def validate_calendar_collection_props(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
) -> tuple[
    list[PropertyTag], dict[PropertyTag, int], dict[PropertyTag, tuple[str, str]]
]:
    """Validate protected properties, CALDAV:calendar-description, and CALDAV:calendar-timezone."""
    ok_props, failed_props = validate_proppatch_properties(set_props, remove_props)
    error_conditions: dict[PropertyTag, tuple[str, str]] = {}

    validators = (
        (_CALENDAR_DESCRIPTION_TAG, _is_valid_calendar_description),
        (_CALENDAR_TIMEZONE_TAG, _is_valid_calendar_timezone),
    )
    for tag, is_valid in validators:
        if (
            tag in set_props
            and tag not in failed_props
            and not is_valid(set_props[tag])
        ):
            ok_props = [p for p in ok_props if p != tag]
            failed_props[tag] = 403
            error_conditions[tag] = (CALDAV, "valid-calendar-data")

    return ok_props, failed_props, error_conditions
