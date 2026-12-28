"""Domain validation for WebDAV PROPPATCH and CalDAV MKCALENDAR properties.

RFC Reference:
    - RFC 4918 Section 9.2: PROPPATCH Method.
    - RFC 4791 Section 5.2.1: CALDAV:calendar-description Property.
    - RFC 4791 Section 5.2.2: CALDAV:calendar-timezone Property.
    - RFC 4791 Section 5.3.1: Creating Calendar Collections (MKCALENDAR).
"""

from collections.abc import Mapping, Sequence

from icaldav.engine.property_specs import DEFAULT_SUPPORTED_COMPONENTS, PROPERTY_SPECS
from icaldav.engine.validation import (
    build_calendar_timezone_ics,
    extract_calendar_timezone_id,
    validate_calendar_timezone,
)
from icaldav.protocol import (
    CALDAV,
    CalDavError,
    CalDavProp,
    ICalComponent,
    decode_supported_calendar_component_set,
)
from icaldav.webdav.engine.property_specs import (
    PropertySpec,
    validate_webdav_proppatch,
)
from icaldav.webdav.protocol.infoset import decode_plain_text_property_value
from icaldav.webdav.store.types import PropertyTag

SUPPORTED_CALENDAR_COMPONENTS: frozenset[str] = frozenset(
    (*DEFAULT_SUPPORTED_COMPONENTS, ICalComponent.VFREEBUSY)
)

_CALENDAR_DESCRIPTION_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
_CALENDAR_TIMEZONE_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)
_CALENDAR_TIMEZONE_ID_TAG = PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE_ID)
_SUPPORTED_COMPONENT_SET_TAG = PropertyTag(
    CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET
)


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


def _is_valid_calendar_timezone_id(raw_value: str) -> bool:
    """Return True iff raw property payload is a known IANA time zone identifier."""
    try:
        tzid = decode_plain_text_property_value(raw_value)
        build_calendar_timezone_ics(tzid)
    except ValueError:
        return False
    return True


def normalize_calendar_timezone_props(
    set_props: Mapping[PropertyTag, str],
    remove_props: Sequence[PropertyTag],
) -> tuple[dict[PropertyTag, str], list[PropertyTag]]:
    """Synchronize `CALDAV:calendar-timezone-id` into canonical `CALDAV:calendar-timezone` storage."""
    normalized_set = dict(set_props)
    normalized_remove = list(remove_props)

    if _CALENDAR_TIMEZONE_ID_TAG in normalized_set:
        raw_tzid = normalized_set.pop(_CALENDAR_TIMEZONE_ID_TAG)
        if _CALENDAR_TIMEZONE_TAG not in normalized_set:
            tzid = decode_plain_text_property_value(raw_tzid)
            normalized_set[_CALENDAR_TIMEZONE_TAG] = build_calendar_timezone_ics(tzid)
        normalized_remove = [
            p for p in normalized_remove if p != _CALENDAR_TIMEZONE_TAG
        ]

    if (
        _CALENDAR_TIMEZONE_ID_TAG in normalized_remove
        and _CALENDAR_TIMEZONE_TAG not in normalized_set
        and _CALENDAR_TIMEZONE_TAG not in normalized_remove
    ):
        normalized_remove.append(_CALENDAR_TIMEZONE_TAG)

    return normalized_set, normalized_remove


def _is_valid_supported_component_set(raw_value: str) -> bool:
    """Return True iff raw property payload declares only supported component types."""
    try:
        comps = decode_supported_calendar_component_set(raw_value)
    except ValueError:
        return False
    return all(comp in SUPPORTED_CALENDAR_COMPONENTS for comp in comps)


def _has_conflicting_timezone_props(
    set_props: Mapping[PropertyTag, str],
    remove_props: Sequence[PropertyTag],
    failed_props: Mapping[PropertyTag, int],
) -> bool:
    """Return True if a single request sets/removes conflicting calendar-timezone and calendar-timezone-id."""
    if _CALENDAR_TIMEZONE_ID_TAG in failed_props:
        return False
    if (
        _CALENDAR_TIMEZONE_TAG in set_props
        and _CALENDAR_TIMEZONE_ID_TAG in set_props
        and _CALENDAR_TIMEZONE_TAG not in failed_props
    ):
        vtz_tzid = extract_calendar_timezone_id(
            decode_plain_text_property_value(set_props[_CALENDAR_TIMEZONE_TAG])
        )
        req_tzid = decode_plain_text_property_value(
            set_props[_CALENDAR_TIMEZONE_ID_TAG]
        )
        return vtz_tzid != req_tzid
    return (
        _CALENDAR_TIMEZONE_TAG in set_props
        and _CALENDAR_TIMEZONE_ID_TAG in remove_props
    ) or (
        _CALENDAR_TIMEZONE_ID_TAG in set_props
        and _CALENDAR_TIMEZONE_TAG in remove_props
    )


def validate_calendar_collection_props(
    set_props: Mapping[PropertyTag, str],
    remove_props: Sequence[PropertyTag],
    *,
    is_mkcalendar: bool = False,
    property_specs: Mapping[PropertyTag, PropertySpec] = PROPERTY_SPECS,
) -> tuple[
    list[PropertyTag], dict[PropertyTag, int], dict[PropertyTag, tuple[str, str]]
]:
    """Validate protected and CalDAV calendar collection properties for PROPPATCH or MKCALENDAR."""
    ok_props, failed_props = validate_webdav_proppatch(
        set_props, remove_props, property_specs, is_collection=True
    )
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
        (
            _CALENDAR_DESCRIPTION_TAG,
            _is_valid_calendar_description,
            CalDavError.VALID_CALENDAR_DATA,
        ),
        (
            _CALENDAR_TIMEZONE_TAG,
            _is_valid_calendar_timezone,
            CalDavError.VALID_CALENDAR_DATA,
        ),
        (
            _CALENDAR_TIMEZONE_ID_TAG,
            _is_valid_calendar_timezone_id,
            CalDavError.VALID_TIMEZONE,
        ),
    )
    for tag, is_valid, err_cond in validators:
        if (
            tag in set_props
            and tag not in failed_props
            and not is_valid(set_props[tag])
        ):
            ok_props = [p for p in ok_props if p != tag]
            failed_props[tag] = 403
            error_conditions[tag] = (CALDAV, err_cond)

    # RFC 7809 §3.1.5: reject mismatched or contradictory updates to the coupled timezone pair.
    if _has_conflicting_timezone_props(set_props, remove_props, failed_props):
        ok_props = [p for p in ok_props if p != _CALENDAR_TIMEZONE_ID_TAG]
        failed_props[_CALENDAR_TIMEZONE_ID_TAG] = 403
        error_conditions[_CALENDAR_TIMEZONE_ID_TAG] = (
            CALDAV,
            CalDavError.VALID_TIMEZONE,
        )

    return ok_props, failed_props, error_conditions
