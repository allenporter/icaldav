"""Unit tests for PROPPATCH XML response building and parsing."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.webdav.protocol import DAV, DavError, DavProp, qname
from icaldav.webdav.store.types import PropertyTag
from icaldav.webdav.xml.codec import encode_infoset
from icaldav.webdav.xml.dom import el
from icaldav.webdav.xml.error import DavErrorCondition
from icaldav.webdav.xml.proppatch import (
    MkcolPropstat,
    build_mkcol_response_xml,
    build_mkcol_xml,
    build_proppatch_response_xml,
    parse_mkcol_request,
    parse_mkcol_response,
    parse_proppatch_response,
)


def test_build_and_parse_successful_proppatch_response() -> None:
    """Test 200 OK Multi-Status PROPPATCH response."""
    tag1 = PropertyTag(DAV, "displayname")
    tag2 = PropertyTag("http://example.com/ns", "custom")

    xml_bytes = build_proppatch_response_xml("/work/", [tag1, tag2])
    assert b"200 OK" in xml_bytes

    parsed = parse_proppatch_response(xml_bytes)
    assert parsed[tag1] == 200
    assert parsed[tag2] == 200


def test_build_and_parse_failed_proppatch_response() -> None:
    """Test atomic failure (403 Forbidden + 424 Failed Dependency) response."""
    tag_protected = PropertyTag(DAV, "getetag")
    tag_ok = PropertyTag(DAV, "displayname")

    xml_bytes = build_proppatch_response_xml(
        "/work/event.ics",
        ok_props=[tag_ok],
        failed_props={tag_protected: 403},
    )
    assert b"403 Forbidden" in xml_bytes
    assert b"424 Failed Dependency" in xml_bytes

    parsed = parse_proppatch_response(xml_bytes)
    assert parsed[tag_protected] == 403
    assert parsed[tag_ok] == 424

    root = ET.fromstring(xml_bytes)
    err_elems = root.findall(
        f".//{qname(DAV, 'error')}/{qname(DAV, 'cannot-modify-protected-property')}"
    )
    assert len(err_elems) == 1


@pytest.mark.parametrize(
    ("xml_bytes", "match"),
    [
        (b"", "Empty XML"),
        (b"<broken", "Invalid XML"),
        (
            b'<e:multistatus xmlns:e="urn:evil"><e:response><e:href>/a</e:href></e:response></e:multistatus>',
            "Expected root tag",
        ),
        (b'<d:multistatus xmlns:d="DAV:"/>', "exactly one DAV:response"),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:href",
        ),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:href>/a</d:href><d:href>/b</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:href",
        ),
        (
            b'<d:multistatus xmlns:d="DAV:">'
            b"<d:response><d:href>/a</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            b"<d:response><d:href>/b</d:href><d:propstat><d:prop><d:displayname/></d:prop>"
            b"<d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat></d:response>"
            b"</d:multistatus>",
            "exactly one DAV:response",
        ),
    ],
    ids=[
        "empty",
        "malformed",
        "spoofed-multistatus-ns",
        "empty-multistatus",
        "missing-href",
        "multiple-hrefs",
        "multiple-responses",
    ],
)
def test_parse_proppatch_response_rejects_invalid_envelopes(
    xml_bytes: bytes,
    match: str,
) -> None:
    """Empty, malformed, spoofed-root, missing/multiple-href, and multi-response bodies raise ValueError."""
    with pytest.raises(ValueError, match=match):
        parse_proppatch_response(xml_bytes)


def test_parse_proppatch_response_no_default_200_and_preserves_null_namespace() -> None:
    """Missing/invalid/duplicate `<DAV:status>` yields 0 (not 200) and preserves `xmlns=""` properties."""
    xml_bytes = (
        b'<d:multistatus xmlns:d="DAV:">'
        b"<d:response><d:href>/a</d:href>"
        b'<d:propstat><d:prop><d:displayname/><foo xmlns=""/></d:prop></d:propstat>'
        b"<d:propstat><d:prop><d:getetag/></d:prop><d:status>BAD</d:status></d:propstat>"
        b"<d:propstat><d:prop><d:owner/></d:prop>"
        b"<d:status>HTTP/1.1 200 OK</d:status><d:status/></d:propstat>"
        b"</d:response></d:multistatus>"
    )
    assert parse_proppatch_response(xml_bytes) == {
        PropertyTag(DAV, "displayname"): 0,
        PropertyTag("", "foo"): 0,
        PropertyTag(DAV, "getetag"): 0,
        PropertyTag(DAV, "owner"): 0,
    }


def test_build_mkcol_xml_round_trips_resourcetypes_plain_infoset_and_null_ns() -> None:
    """build_mkcol_xml encodes resourcetypes, plain text, Infoset, and null-namespace props."""
    ext_ns = "http://example.com/ns/"
    comp_tag = PropertyTag(ext_ns, "config")
    xml_bytes = build_mkcol_xml(
        resourcetypes=(
            PropertyTag(DAV, "collection"),
            PropertyTag(ext_ns, "special"),
        ),
        set_props={
            PropertyTag(DAV, "displayname"): "Special <a & b>",
            comp_tag: encode_infoset(
                el(qname(ext_ns, "config"), el(qname(ext_ns, "v")))
            ),
            PropertyTag("", "bare"): "value",
        },
    )
    set_props, resourcetypes = parse_mkcol_request(xml_bytes)
    assert resourcetypes == (f"{{{DAV}}}collection", f"{{{ext_ns}}}special")
    assert set_props[PropertyTag(DAV, "displayname")] == "Special <a & b>"
    assert set_props[PropertyTag("", "bare")] == "value"
    assert comp_tag in set_props


def test_build_mkcol_xml_allows_empty_resourcetypes_element() -> None:
    """build_mkcol_xml supports empty DAV:resourcetype for testing server rejection."""
    xml_bytes = build_mkcol_xml(resourcetypes=())
    assert parse_mkcol_request(xml_bytes) == ({}, ())


@pytest.mark.parametrize(
    ("resourcetypes", "set_props", "match"),
    [
        (None, None, "at least one property"),
        (None, {}, "at least one property"),
        (
            (PropertyTag(DAV, "collection"),),
            {PropertyTag(DAV, "resourcetype"): "x"},
            "both resourcetypes and set_props",
        ),
        (
            (PropertyTag("", "collection"),),
            None,
            "non-empty namespace and name",
        ),
        (
            (PropertyTag(DAV, ""),),
            None,
            "non-empty namespace and name",
        ),
        (
            (PropertyTag("urn:bad}", "collection"),),
            None,
            "must not contain",
        ),
        (
            None,
            {PropertyTag("", ""): "x"},
            "non-empty name",
        ),
        (
            None,
            {PropertyTag("urn:bad}", "prop"): "x"},
            "must not contain",
        ),
        (
            (PropertyTag(DAV, "collection"), PropertyTag(DAV, "collection")),
            None,
            "Duplicate DAV:resourcetype",
        ),
        (
            None,
            {PropertyTag(DAV, "displayname"): encode_infoset(el(qname(DAV, "other")))},
            "does not match",
        ),
    ],
)
def test_build_mkcol_xml_rejects_invalid_inputs(
    resourcetypes: tuple[PropertyTag, ...] | None,
    set_props: dict[PropertyTag, str] | None,
    match: str,
) -> None:
    with pytest.raises(ValueError, match=match):
        build_mkcol_xml(resourcetypes=resourcetypes, set_props=set_props)


def test_parse_mkcol_response_rfc5689_error_and_success_examples() -> None:
    """parse_mkcol_response parses RFC 5689 §3.5 failure and §4.1.1 success bodies."""
    error_xml = (
        b'<?xml version="1.0" encoding="utf-8" ?>'
        b'<D:mkcol-response xmlns:D="DAV:">'
        b"  <D:propstat>"
        b"    <D:prop><D:resourcetype/></D:prop>"
        b"    <D:status>HTTP/1.1 403 Forbidden</D:status>"
        b"    <D:error><D:valid-resourcetype/></D:error>"
        b"    <D:responsedescription>Resource type is not supported</D:responsedescription>"
        b"  </D:propstat>"
        b"  <D:propstat>"
        b'    <D:prop><D:displayname/><bare xmlns=""/></D:prop>'
        b"    <D:status>HTTP/1.1 424 Failed Dependency</D:status>"
        b"  </D:propstat>"
        b"</D:mkcol-response>"
    )
    assert parse_mkcol_response(error_xml) == (
        MkcolPropstat(
            status=403,
            props=(PropertyTag(DAV, DavProp.RESOURCETYPE),),
            error_conditions=(
                DavErrorCondition(tag=PropertyTag(DAV, DavError.VALID_RESOURCETYPE)),
            ),
            description="Resource type is not supported",
        ),
        MkcolPropstat(
            status=424,
            props=(PropertyTag(DAV, DavProp.DISPLAYNAME), PropertyTag("", "bare")),
        ),
    )

    ok_xml = (
        b'<?xml version="1.0" encoding="utf-8" ?>'
        b'<D:mkcol-response xmlns:D="DAV:">'
        b"  <D:propstat>"
        b"    <D:prop><D:resourcetype/><D:displayname/></D:prop>"
        b"    <D:status>HTTP/1.1 200 OK</D:status>"
        b"  </D:propstat>"
        b"</D:mkcol-response>"
    )
    assert parse_mkcol_response(ok_xml) == (
        MkcolPropstat(
            status=200,
            props=(
                PropertyTag(DAV, DavProp.RESOURCETYPE),
                PropertyTag(DAV, DavProp.DISPLAYNAME),
            ),
        ),
    )


def test_build_and_parse_mkcol_response_round_trip() -> None:
    """parse_mkcol_response round-trips build_mkcol_response_xml output."""
    xml_bytes = build_mkcol_response_xml(
        ok_props=[PropertyTag(DAV, DavProp.DISPLAYNAME)],
        failed_props={PropertyTag(DAV, DavProp.RESOURCETYPE): 403},
        error_conditions={
            PropertyTag(DAV, DavProp.RESOURCETYPE): (DAV, DavError.VALID_RESOURCETYPE)
        },
    )
    assert parse_mkcol_response(xml_bytes) == (
        MkcolPropstat(
            status=403,
            props=(PropertyTag(DAV, DavProp.RESOURCETYPE),),
            error_conditions=(
                DavErrorCondition(tag=PropertyTag(DAV, DavError.VALID_RESOURCETYPE)),
            ),
        ),
        MkcolPropstat(status=424, props=(PropertyTag(DAV, DavProp.DISPLAYNAME),)),
    )


@pytest.mark.parametrize(
    ("xml_bytes", "match"),
    [
        (b"", "Empty XML"),
        (b"<broken", "Invalid XML"),
        (b'<e:mkcol-response xmlns:e="urn:evil"/>', "Expected root tag"),
        (b'<D:mkcol-response xmlns:D="DAV:"/>', "at least one DAV:propstat"),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
            b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
            b"</D:propstat></D:mkcol-response>",
            "exactly one DAV:prop",
        ),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
            b"<D:prop><D:displayname/></D:prop>"
            b"</D:propstat></D:mkcol-response>",
            "exactly one DAV:status",
        ),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
            b"<D:prop><D:displayname/></D:prop>"
            b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
            b"<D:status>HTTP/1.1 424 Failed Dependency</D:status>"
            b"</D:propstat></D:mkcol-response>",
            "exactly one DAV:status",
        ),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:extra/>'
            b"<D:propstat><D:prop><D:displayname/></D:prop>"
            b"<D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat>"
            b"</D:mkcol-response>",
            "Unexpected child element",
        ),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
            b"<D:prop><D:displayname>oops</D:displayname></D:prop>"
            b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
            b"</D:propstat></D:mkcol-response>",
            "must be an empty element",
        ),
        (
            b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
            b"<D:prop><D:displayname/></D:prop>"
            b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
            b"<D:responsedescription><D:bad/></D:responsedescription>"
            b"</D:propstat></D:mkcol-response>",
            "must contain only text",
        ),
    ],
)
def test_parse_mkcol_response_rejects_invalid_xml(xml_bytes: bytes, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        parse_mkcol_response(xml_bytes)


def test_parse_mkcol_response_ignores_foreign_extensions_and_dedupes_props() -> None:
    """RFC 4918 §17 foreign elements are ignored and duplicate prop tags are deduplicated."""
    xml_bytes = (
        b'<D:mkcol-response xmlns:D="DAV:" xmlns:X="urn:ext">'
        b"<X:extra/>"
        b"<D:propstat><X:note/>"
        b"<D:prop><D:displayname/><D:displayname/></D:prop>"
        b"<D:status>HTTP/1.1 403 Forbidden</D:status>"
        b"</D:propstat></D:mkcol-response>"
    )
    assert parse_mkcol_response(xml_bytes) == (
        MkcolPropstat(status=403, props=(PropertyTag(DAV, DavProp.DISPLAYNAME),)),
    )


def test_parse_mkcol_response_unparseable_status_yields_zero() -> None:
    xml_bytes = (
        b'<D:mkcol-response xmlns:D="DAV:"><D:propstat>'
        b"<D:prop><D:displayname/></D:prop>"
        b"<D:status>BAD</D:status>"
        b"</D:propstat></D:mkcol-response>"
    )
    assert parse_mkcol_response(xml_bytes) == (
        MkcolPropstat(status=0, props=(PropertyTag(DAV, DavProp.DISPLAYNAME),)),
    )
