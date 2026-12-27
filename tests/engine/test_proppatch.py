"""Unit tests for domain PROPPATCH and MKCALENDAR property validation."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.property_specs import PROPERTY_SPECS
from icaldav.engine.proppatch import validate_calendar_collection_props
from icaldav.webdav.engine.property_specs import (
    protected_property_tags,
    validate_webdav_proppatch,
)
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import encode_infoset
from icaldav.webdav.xml.namespaces import DAV, DavProp
from icaldav.xml.namespaces import CALDAV, CalDavProp
from icaldav.xml.proppatch import encode_supported_calendar_component_set


def test_validate_proppatch_properties_splits_ok_and_protected() -> None:
    """Dead properties pass while protected live properties fail with 403."""
    dead_tag = PropertyTag("http://example.com/ns", "color")
    etag_tag = PropertyTag(DAV, DavProp.GETETAG)
    acl_tag = PropertyTag(DAV, DavProp.ACL)

    ok_props, failed_props = validate_webdav_proppatch(
        {dead_tag: "blue", etag_tag: "fake"},
        [acl_tag],
        PROPERTY_SPECS,
        is_collection=True,
    )
    assert ok_props == [dead_tag]
    assert failed_props == {etag_tag: 403, acl_tag: 403}


def test_validate_proppatch_properties_blocks_collection_only_on_resources() -> None:
    """is_collection=False blocks collection-only CalDAV properties on resources."""
    desc_tag = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
    ok_props, failed_props = validate_webdav_proppatch(
        {desc_tag: "desc"},
        [],
        PROPERTY_SPECS,
        is_collection=False,
    )
    assert ok_props == []
    assert failed_props == {desc_tag: 403}
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in protected_property_tags(
        PROPERTY_SPECS, is_collection=True
    )


@pytest.mark.parametrize(
    ("prop_name", "value", "expect_valid"),
    [
        (CalDavProp.CALENDAR_DESCRIPTION, "My Calendar", True),
        (
            CalDavProp.CALENDAR_DESCRIPTION,
            encode_infoset(
                ET.fromstring(
                    "<C:calendar-description xmlns:C='urn:ietf:params:xml:ns:caldav'><child/></C:calendar-description>"
                )
            ),
            False,
        ),
        (
            CalDavProp.CALENDAR_TIMEZONE,
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
            "BEGIN:VTIMEZONE\r\nTZID:UTC\r\n"
            "BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0000\r\nEND:STANDARD\r\n"
            "END:VTIMEZONE\r\nEND:VCALENDAR\r\n",
            True,
        ),
        (CalDavProp.CALENDAR_TIMEZONE, "NOT A VTIMEZONE", False),
    ],
    ids=["valid-desc", "nested-xml-desc", "valid-tz", "invalid-tz"],
)
def test_validate_calendar_collection_props(
    prop_name: str, value: str, expect_valid: bool
) -> None:
    """Validate CALDAV:calendar-description and CALDAV:calendar-timezone values."""
    tag = PropertyTag(CALDAV, prop_name)
    ok_props, failed_props, error_conditions = validate_calendar_collection_props(
        {tag: value}, []
    )
    if expect_valid:
        assert ok_props == [tag]
        assert failed_props == {}
        assert error_conditions == {}
    else:
        assert ok_props == []
        assert failed_props == {tag: 403}
        assert error_conditions == {tag: (CALDAV, "valid-calendar-data")}


def test_validate_supported_component_set_mkcalendar_vs_proppatch() -> None:
    """RFC 4791 §5.2.3: supported-calendar-component-set is writable only on MKCALENDAR."""
    sccs_tag = PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)
    disp_tag = PropertyTag(DAV, DavProp.DISPLAYNAME)
    valid_sccs = encode_supported_calendar_component_set(["VEVENT", "VFREEBUSY"])

    ok_props, failed_props, error_conditions = validate_calendar_collection_props(
        {disp_tag: "Events", sccs_tag: valid_sccs}, [], is_mkcalendar=True
    )
    assert ok_props == [disp_tag, sccs_tag]
    assert failed_props == {}
    assert error_conditions == {}

    ok_pp, failed_pp, err_pp = validate_calendar_collection_props(
        {sccs_tag: valid_sccs}, []
    )
    assert ok_pp == []
    assert failed_pp == {sccs_tag: 403}
    assert err_pp == {}

    ok_rem, failed_rem, _ = validate_calendar_collection_props(
        {sccs_tag: valid_sccs}, [sccs_tag], is_mkcalendar=True
    )
    assert ok_rem == []
    assert failed_rem == {sccs_tag: 403}


@pytest.mark.parametrize(
    "raw_value",
    [
        "",
        encode_supported_calendar_component_set(["VTIMEZONE"]),
        encode_supported_calendar_component_set(["BOGUS"]),
        encode_supported_calendar_component_set(["X-CUSTOM"]),
    ],
    ids=["empty", "vtimezone-only", "unknown", "non-standard"],
)
def test_validate_supported_component_set_mkcalendar_rejects_unsupported(
    raw_value: str,
) -> None:
    """MKCALENDAR returns 409 Conflict with no DAV:error for invalid/unsupported component sets."""
    sccs_tag = PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET)
    disp_tag = PropertyTag(DAV, DavProp.DISPLAYNAME)
    ok_props, failed_props, error_conditions = validate_calendar_collection_props(
        {disp_tag: "Events", sccs_tag: raw_value}, [], is_mkcalendar=True
    )
    assert ok_props == [disp_tag]
    assert failed_props == {sccs_tag: 409}
    assert error_conditions == {}
