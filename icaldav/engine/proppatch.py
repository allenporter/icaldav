"""Domain validation for WebDAV PROPPATCH and CalDAV MKCALENDAR properties.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4791 Section 5.2.1: CALDAV:calendar-description Property.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 5.3.1: Creating Calendar Collections (MKCALENDAR).
"""

from icaldav.engine.property_specs import DEFAULT_SUPPORTED_COMPONENTS, PROPERTY_SPECS
from icaldav.engine.validation import validate_calendar_timezone
from icaldav.protocol import (
    CALDAV,
    CalDavError,
    CalDavProp,
    ICalComponent,
    decode_supported_calendar_component_set,
)
from icaldav.webdav.protocol import decode_plain_text_property_value
from icaldav.webdav.store.types import PropertyTag

PROTECTED_PROPERTIES: frozenset[PropertyTag] = frozenset(
    tag for tag, spec in PROPERTY_SPECS.items() if spec.protected
)

COLLECTION_ONLY_CALDAV_PROPERTIES: frozenset[PropertyTag] = frozenset(
    tag for tag, spec in PROPERTY_SPECS.items() if spec.collection_only
)

SUPPORTED_CALENDAR_COMPONENTS: frozenset[str] = frozenset(
    (*DEFAULT_SUPPORTED_COMPONENTS, ICalComponent.VFREEBUSY)
)

_CALENDAR_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALENDAR_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


def validate_proppatch_properties(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
    *,
    extra_protected: frozenset[PropertyTag] | None = None,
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
        if tag in protected:
            failed_props[tag] = 403
        else:
            ok_props.append(tag)

    return ok_props, failed_props


def _is_valid_calendar_description(raw_value: str) -> bool:
    """Return True iff raw property payload is valid plain text for calendar-description."""
    try:
        decode_plain_text_property_value(raw_value)
    except ValueError:
        return False
    return True


def _is_valid_calendar_timezone(raw_value: str) -> bool:
    """Return True iff raw property payload is a valid VTIMEZONE calendar-timezone."""
    try:
        tz_text = decode_plain_text_property_value(raw_value)
    except ValueError:
        return False
    return validate_calendar_timezone(tz_text) is None


def _is_valid_supported_component_set(raw_value: str) -> bool:
    """Return True iff raw property payload declares only supported component types."""
    try:
        comps = decode_supported_calendar_component_set(raw_value)
    except ValueError:
        return False
    return all(comp in SUPPORTED_CALENDAR_COMPONENTS for comp in comps)


def validate_calendar_collection_props(
    set_props: dict[PropertyTag, str],
    remove_props: list[PropertyTag],
    *,
    is_mkcalendar: bool = False,
) -> tuple[
    list[PropertyTag], dict[PropertyTag, int], dict[PropertyTag, tuple[str, str]]
]:
    """Validate protected and CalDAV calendar collection properties for PROPPATCH or MKCALENDAR."""
    ok_props, failed_props = validate_proppatch_properties(set_props, remove_props)
    error_conditions: dict[PropertyTag, tuple[str, str]] = {}

    if (
        is_mkcalendar
        and _SUPPORTED_COMPONENT_SET_TAG in set_props
        and _SUPPORTED_COMPONENT_SET_TAG not in remove_props
    ):
        # RFC 4791 §5.2.3 permits initializing this protected property on MKCALENDAR.
        failed_props.pop(_SUPPORTED_COMPONENT_SET_TAG, None)
        if _is_valid_supported_component_set(set_props[_SUPPORTED_COMPONENT_SET_TAG]):
            ok_props.append(_SUPPORTED_COMPONENT_SET_TAG)
        else:
            failed_props[_SUPPORTED_COMPONENT_SET_TAG] = 409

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
            error_conditions[tag] = (CALDAV, CalDavError.VALID_CALENDAR_DATA)

    return ok_props, failed_props, error_conditions
