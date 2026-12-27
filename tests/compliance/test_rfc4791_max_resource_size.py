"""RFC 4791 §5.2.5 & §5.3.2.1 Compliance Tests: CALDAV:max-resource-size."""

import xml.etree.ElementTree as ET

import pytest

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.server.router import CalDavRouter
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CalendarResource, CollectionKind
from icaldav.webdav.protocol import DAV, qname
from icaldav.webdav.store.types import ResourcePath
from tests.compliance.conftest import ComplianceClientFactory


def _event_of_exact_octet_size(uid: str, target_bytes: int) -> bytes:
    """Build a valid VEVENT .ics payload of exact UTF-8 byte length `target_bytes`."""
    prefix = (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        "DTSTAMP:20260101T000000Z\r\n"
        "DTSTART:20260104T150000Z\r\n"
        "DTEND:20260104T160000Z\r\n"
        "DESCRIPTION:"
    )
    suffix = "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    pad_len = target_bytes - len(prefix.encode("utf-8")) - len(suffix.encode("utf-8"))
    assert pad_len >= 0
    payload = (prefix + ("X" * pad_len) + suffix).encode("utf-8")
    assert len(payload) == target_bytes
    return payload


_EXPECTED_MAX_RESOURCE_SIZE_ERROR = (
    403,
    "application/xml",
    qname(DAV, "error"),
    [(qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE), None, 0)],
)


async def _parse_dav_error(
    resp,
) -> tuple[int, str, str, list[tuple[str, str | None, int]]]:
    """Return `(status, content_type, root_tag, [(child.tag, child.text, len(child)), ...])`."""
    root = ET.fromstring(await resp.read())
    children = [(c.tag, c.text, len(c)) for c in root]
    return resp.status, resp.content_type, root.tag, children


async def test_put_enforces_exact_octet_boundary_and_returns_403_precondition(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """RFC 4791 §5.3.2.1: PUT <= max-resource-size succeeds; max+1 fails with 403 <C:max-resource-size/>."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    limit = 300
    client = await make_client(max_resource_size=limit)

    exact_payload = _event_of_exact_octet_size("exact@example.com", limit)
    ok_resp = await client.put(
        "/work/exact.ics",
        data=exact_payload,
        headers={"Content-Type": "text/calendar"},
    )
    assert ok_resp.status == 201

    too_big = _event_of_exact_octet_size("over@example.com", limit + 1)
    err_resp = await client.put(
        "/work/over.ics",
        data=too_big,
        headers={"Content-Type": "text/calendar"},
    )
    assert await _parse_dav_error(err_resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR
    assert await store.get_resource(ResourcePath.parse("/work/over.ics")) is None


async def test_put_exceeding_client_max_size_still_returns_403_not_413(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """PUT body exceeding aiohttp client_max_size succeeds when <= max_resource_size and returns 403 when >."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=300, client_max_size=250)

    mid_ok = _event_of_exact_octet_size("mid@example.com", 280)
    ok_resp = await client.put(
        "/work/mid.ics",
        data=mid_ok,
        headers={"Content-Type": "text/calendar"},
    )
    assert ok_resp.status == 201

    too_big = _event_of_exact_octet_size("big@example.com", 400)
    resp = await client.put(
        "/work/big.ics",
        data=too_big,
        headers={"Content-Type": "text/calendar"},
    )
    assert await _parse_dav_error(resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR


async def test_copy_and_move_enforce_max_resource_size_precondition(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """RFC 4791 §5.3.2.1: COPY/MOVE succeeds at exact boundary and fails 403 <C:max-resource-size/> when oversized."""
    await store.create_collection("/src", kind=CollectionKind.CALENDAR)
    await store.create_collection("/dst", kind=CollectionKind.CALENDAR)
    exact = _event_of_exact_octet_size("exact-cm@example.com", 300).decode("utf-8")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/src/exact.ics"),
            etag="etag-exact",
            ics_data=exact,
            uid="exact-cm@example.com",
        )
    )
    oversized = _event_of_exact_octet_size("stored@example.com", 350).decode("utf-8")
    await store.save_resource(
        CalendarResource(
            path=ResourcePath.parse("/src/oversized.ics"),
            etag="etag-oversized",
            ics_data=oversized,
            uid="stored@example.com",
        )
    )
    client = await make_client(max_resource_size=300)

    copy_ok = await client.request(
        "COPY", "/src/exact.ics", headers={"Destination": "/dst/exact-copy.ics"}
    )
    assert copy_ok.status == 201

    copy_resp = await client.request(
        "COPY",
        "/src/oversized.ics",
        headers={"Destination": "/dst/copied.ics"},
    )
    assert await _parse_dav_error(copy_resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR
    assert await store.get_resource(ResourcePath.parse("/dst/copied.ics")) is None

    move_resp = await client.request(
        "MOVE",
        "/src/oversized.ics",
        headers={"Destination": "/dst/moved.ics"},
    )
    assert await _parse_dav_error(move_resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR
    assert await store.get_resource(ResourcePath.parse("/dst/moved.ics")) is None
    assert (
        await store.get_resource(ResourcePath.parse("/src/oversized.ics")) is not None
    )


async def test_propfind_advertises_configured_size_and_excludes_from_allprop(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """RFC 4791 §5.2.5: Explicit PROPFIND returns configured limit; DAV:allprop excludes it."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=4096)

    explicit_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:max-resource-size/></D:prop>"
        b"</D:propfind>"
    )
    allprop_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
    )

    exp_resp = await client.request(
        "PROPFIND", "/work/", data=explicit_body, headers={"Depth": "0"}
    )
    assert exp_resp.status == 207
    exp_root = ET.fromstring(await exp_resp.read())
    exp_status = exp_root.find(f".//{qname(DAV, 'status')}")
    assert exp_status is not None and "200" in (exp_status.text or "")
    mrs = exp_root.find(f".//{qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)}")
    assert mrs is not None
    assert mrs.text == "4096"

    all_resp = await client.request(
        "PROPFIND", "/work/", data=allprop_body, headers={"Depth": "0"}
    )
    assert all_resp.status == 207
    all_root = ET.fromstring(await all_resp.read())
    all_status = all_root.find(f".//{qname(DAV, 'status')}")
    assert all_status is not None and "200" in (all_status.text or "")
    assert all_root.find(f".//{qname(DAV, 'resourcetype')}") is not None
    assert all_root.find(f".//{qname(CALDAV, CalDavProp.MAX_RESOURCE_SIZE)}") is None


async def test_max_resource_size_none_omits_property_and_allows_put(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """When max_resource_size=None, CALDAV:max-resource-size returns 404 and PUT bypasses client_max_size."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=None, client_max_size=250)

    explicit_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:max-resource-size/></D:prop>"
        b"</D:propfind>"
    )
    resp = await client.request(
        "PROPFIND", "/work/", data=explicit_body, headers={"Depth": "0"}
    )
    assert resp.status == 207
    root = ET.fromstring(await resp.read())
    propstats = root.findall(f".//{qname(DAV, 'propstat')}")
    assert len(propstats) == 1
    status_elem = propstats[0].find(qname(DAV, "status"))
    assert status_elem is not None and "404" in (status_elem.text or "")

    payload = _event_of_exact_octet_size("unlimited@example.com", 500)
    put_resp = await client.put(
        "/work/unlimited.ics",
        data=payload,
        headers={"Content-Type": "text/calendar"},
    )
    assert put_resp.status == 201


async def test_chunked_put_enforces_exact_boundary(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """Chunked PUT (without Content-Length) enforces exact octet boundary via streaming read."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    limit = 300
    client = await make_client(max_resource_size=limit)

    async def _chunked(data: bytes):
        for i in range(0, len(data), 32):
            yield data[i : i + 32]

    ok_resp = await client.put(
        "/work/chunk-ok.ics",
        data=_chunked(_event_of_exact_octet_size("chunk-ok@example.com", limit)),
        headers={"Content-Type": "text/calendar"},
    )
    assert ok_resp.status == 201

    err_resp = await client.put(
        "/work/chunk-over.ics",
        data=_chunked(
            _event_of_exact_octet_size("chunk-over@example.com", limit + 2048)
        ),
        headers={"Content-Type": "text/calendar"},
    )
    assert await _parse_dav_error(err_resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR

    # Follow-up request on the same client verifies keep-alive connection health
    follow_up = await client.get("/work/chunk-ok.ics")
    assert follow_up.status == 200


async def test_multibyte_utf8_counts_octets_not_characters(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """RFC 4791 §5.2.5: Size limit is measured in UTF-8 octets, not character count."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    # Build an event with 4-byte UTF-8 emojis so len(str) <= limit < len(utf8_bytes)
    ics = (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Test//EN\r\n"
        "BEGIN:VEVENT\r\nUID:utf8@example.com\r\n"
        "DTSTAMP:20260101T000000Z\r\nDTSTART:20260104T150000Z\r\n"
        "DTEND:20260104T160000Z\r\n"
        "SUMMARY:" + ("🎉" * 20) + "\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n"
    )
    byte_len = len(ics.encode("utf-8"))
    char_len = len(ics)
    assert char_len < byte_len
    client = await make_client(max_resource_size=byte_len - 1)

    resp = await client.put(
        "/work/utf8.ics",
        data=ics.encode("utf-8"),
        headers={"Content-Type": "text/calendar"},
    )
    assert await _parse_dav_error(resp) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR


async def test_oversized_put_overwrite_preserves_existing_resource(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """Replacing an existing resource with an oversized PUT fails 403 and preserves original data."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    limit = 300
    client = await make_client(max_resource_size=limit)

    original = _event_of_exact_octet_size("keep@example.com", 250)
    put1 = await client.put(
        "/work/keep.ics",
        data=original,
        headers={"Content-Type": "text/calendar"},
    )
    assert put1.status == 201
    orig_etag = put1.headers["ETag"]

    oversized = _event_of_exact_octet_size("keep@example.com", limit + 1)
    put2 = await client.put(
        "/work/keep.ics",
        data=oversized,
        headers={"Content-Type": "text/calendar"},
    )
    assert await _parse_dav_error(put2) == _EXPECTED_MAX_RESOURCE_SIZE_ERROR

    get_resp = await client.get("/work/keep.ics")
    assert get_resp.status == 200
    assert get_resp.headers["ETag"] == orig_etag
    assert await get_resp.read() == original


async def test_propfind_max_resource_size_absent_on_non_calendar_and_protected_on_proppatch(
    store: MemoryStore,
    make_client: ComplianceClientFactory,
) -> None:
    """RFC 4791 §5.2.5: max-resource-size is 404 on non-calendars and protected against PROPPATCH."""
    await store.create_collection("/work", kind=CollectionKind.CALENDAR)
    client = await make_client(max_resource_size=4096)

    propfind_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:prop><C:max-resource-size/></D:prop>"
        b"</D:propfind>"
    )
    proppatch_body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop><C:max-resource-size>999</C:max-resource-size></D:prop></D:set>"
        b"</D:propertyupdate>"
    )

    root_resp = await client.request(
        "PROPFIND", "/", data=propfind_body, headers={"Depth": "0"}
    )
    assert root_resp.status == 207
    root_xml = ET.fromstring(await root_resp.read())
    root_status = root_xml.find(f".//{qname(DAV, 'status')}")
    assert root_status is not None and "404" in (root_status.text or "")

    patch_resp = await client.request("PROPPATCH", "/work/", data=proppatch_body)
    assert patch_resp.status == 207
    patch_xml = ET.fromstring(await patch_resp.read())
    patch_status = patch_xml.find(f".//{qname(DAV, 'status')}")
    assert patch_status is not None and "403" in (patch_status.text or "")


@pytest.mark.parametrize("bad_size", [0, -1, -1024])
def test_invalid_max_resource_size_raises_value_error(bad_size: int) -> None:
    """RFC 4791 §5.2.5: max_resource_size must be a positive integer or None."""
    with pytest.raises(ValueError, match="positive integer"):
        CalDavRouter(MemoryStore(), max_resource_size=bad_size)


def test_negative_client_max_size_raises_value_error() -> None:
    """client_max_size must be a positive integer."""
    for bad in (-1, 0):
        with pytest.raises(ValueError, match="positive integer"):
            CalDavRouter(MemoryStore(), client_max_size=bad)
