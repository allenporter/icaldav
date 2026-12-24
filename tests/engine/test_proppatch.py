"""Unit tests for domain PROPPATCH and MKCALENDAR property validation."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.engine.proppatch import (
    COLLECTION_ONLY_CALDAV_PROPERTIES,
    PROTECTED_PROPERTIES,
    validate_calendar_collection_props,
    validate_proppatch_properties,
)
from icaldav.store.types import PropertyTag
from icaldav.xml.codec import encode_infoset
from icaldav.xml.namespaces import CALDAV, DAV, CalDavProp, DavProp


def test_validate_proppatch_properties_splits_ok_and_protected() -> None:
    """Dead properties pass while protected live properties fail with 403."""
    dead_tag = PropertyTag("http://example.com/ns", "color")
    etag_tag = PropertyTag(DAV, DavProp.GETETAG)
    acl_tag = PropertyTag(DAV, DavProp.ACL)

    ok_props, failed_props = validate_proppatch_properties(
        {dead_tag: "blue", etag_tag: "fake"},
        [acl_tag],
    )
    assert ok_props == [dead_tag]
    assert failed_props == {etag_tag: 403, acl_tag: 403}


def test_validate_proppatch_properties_extra_protected() -> None:
    """extra_protected blocks collection-only CalDAV properties on resources."""
    desc_tag = PropertyTag(CALDAV, CalDavProp.CALENDAR_DESCRIPTION)
    ok_props, failed_props = validate_proppatch_properties(
        {desc_tag: "desc"},
        [],
        extra_protected=COLLECTION_ONLY_CALDAV_PROPERTIES,
    )
    assert ok_props == []
    assert failed_props == {desc_tag: 403}
    assert PropertyTag(DAV, DavProp.RESOURCETYPE) in PROTECTED_PROPERTIES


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
