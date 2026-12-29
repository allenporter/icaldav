"""Unit tests for RFC 5689 extended MKCOL XML helpers and CalDAV/WebDAV edge cases."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.protocol import CALDAV, CalDavProp
from icaldav.server.router import create_app as create_caldav_app
from icaldav.store.memory import MemoryStore
from icaldav.store.types import CollectionKind
from icaldav.webdav.protocol import DAV, DavError, DavProp, qname
from icaldav.webdav.server.router import create_app as create_webdav_app
from icaldav.webdav.store import MemoryPropertyStore, WebDavStorage
from icaldav.webdav.store.memory import MemoryWebDavStore
from icaldav.webdav.store.types import CollectionPath, PropertyTag
from icaldav.webdav.xml.proppatch import build_mkcol_response_xml, parse_mkcol_request

_XML_HEADERS = {"Content-Type": "application/xml"}


def test_parse_mkcol_request_extracts_resourcetype_and_props() -> None:
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
        b"<D:displayname>First</D:displayname>"
        b"</D:prop></D:set>"
        b"<D:set><D:prop><D:displayname>Second</D:displayname></D:prop></D:set>"
        b"</D:mkcol>"
    )
    set_props, resourcetypes = parse_mkcol_request(body)
    assert resourcetypes == (
        "{DAV:}collection",
        "{urn:ietf:params:xml:ns:caldav}calendar",
    )
    assert set_props == {PropertyTag(DAV, DavProp.DISPLAYNAME): "Second"}


@pytest.mark.parametrize(
    "bad_xml",
    [
        b"",
        b"<D:mkcol",
        b'<D:mkcol xmlns:D="DAV:"/>',
        b'<D:mkcol xmlns:D="DAV:"><D:remove><D:prop><D:displayname/></D:prop></D:remove></D:mkcol>',
        b'<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>',
    ],
)
def test_parse_mkcol_request_rejects_invalid_xml(bad_xml: bytes) -> None:
    with pytest.raises(ValueError):
        parse_mkcol_request(bad_xml)


def test_build_mkcol_response_xml_includes_error_and_424() -> None:
    xml_bytes = build_mkcol_response_xml(
        ok_props=[PropertyTag(DAV, DavProp.DISPLAYNAME)],
        failed_props={PropertyTag(DAV, DavProp.RESOURCETYPE): 403},
        error_conditions={
            PropertyTag(DAV, DavProp.RESOURCETYPE): (DAV, DavError.VALID_RESOURCETYPE)
        },
    )
    root = ET.fromstring(xml_bytes)
    assert root.tag == "{DAV:}mkcol-response"
    assert root.find(f".//{qname(DAV, DavError.VALID_RESOURCETYPE)}") is not None
    assert b"424 Failed Dependency" in xml_bytes


async def test_extended_mkcol_without_property_store_rejects_dead_props() -> None:
    """When WebDavStorage has no PropertyStore, setting dead props fails atomically with 403."""
    store = MemoryWebDavStore()
    app = create_webdav_app(WebDavStorage(files=store))
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:resourcetype><D:collection/></D:resourcetype>"
        b"<D:displayname>NoPropStore</D:displayname>"
        b"</D:prop></D:set></D:mkcol>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/noprop/", data=body, headers=_XML_HEADERS
        )
        assert resp.status == 403
        raw = await resp.read()
        root = ET.fromstring(raw)
        assert root.tag == "{DAV:}mkcol-response"
        assert b"424 Failed Dependency" in raw
        assert root.find(f".//{qname(DAV, DavProp.RESOURCETYPE)}") is not None
        assert await store.get_collection_meta(CollectionPath(path="/noprop")) is None


async def test_caldav_extended_mkcol_with_component_set_and_timezone_id() -> None:
    """Extended MKCOL on CalDavRouter normalizes component-set and calendar-timezone-id."""
    store = MemoryStore()
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    app = create_caldav_app(store, default_user="alice")
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
        b"<C:calendar-timezone-id>America/New_York</C:calendar-timezone-id>"
        b'<C:supported-calendar-component-set><C:comp name="VEVENT"/></C:supported-calendar-component-set>'
        b"</D:prop></D:set></D:mkcol>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/calendars/events/", data=body, headers=_XML_HEADERS
        )
        assert resp.status == 201
        assert (await resp.read()) == b""
        coll = CollectionPath(path="/calendars/events")
        assert await store.get_collection_kind(coll) == CollectionKind.CALENDAR
        props = await store.get_properties(coll)
        assert PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE) in props
        assert (
            "America/New_York"
            in props[PropertyTag(CALDAV, CalDavProp.CALENDAR_TIMEZONE)]
        )
        assert PropertyTag(CALDAV, CalDavProp.SUPPORTED_CALENDAR_COMPONENT_SET) in props


async def test_caldav_extended_mkcol_invalid_timezone_id_rolls_back() -> None:
    """Invalid CALDAV:calendar-timezone-id in extended MKCOL rolls back with <DAV:mkcol-response>."""
    store = MemoryStore()
    await store.create_collection(
        CollectionPath(path="/calendars"), kind=CollectionKind.COLLECTION
    )
    app = create_caldav_app(store, default_user="alice")
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
        b"<D:displayname>BadTZ</D:displayname>"
        b"<C:calendar-timezone-id>Not/A_Real_Zone</C:calendar-timezone-id>"
        b"</D:prop></D:set></D:mkcol>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/calendars/badtz/", data=body, headers=_XML_HEADERS
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.tag == "{DAV:}mkcol-response"
        assert (
            await store.collection_exists(CollectionPath(path="/calendars/badtz"))
            is False
        )


async def test_chunked_extended_mkcol_preserves_full_xml_body() -> None:
    """Chunked Transfer-Encoding extended MKCOL must not drop byte 0 of the XML body."""
    files = MemoryWebDavStore()
    props = MemoryPropertyStore()
    app = create_webdav_app(WebDavStorage(files=files, properties=props))
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:resourcetype><D:collection/></D:resourcetype>"
        b"<D:displayname>Chunked</D:displayname>"
        b"</D:prop></D:set></D:mkcol>"
    )

    async def _chunks() -> AsyncIterator[bytes]:
        yield body[:10]
        yield body[10:]

    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/chunked/", data=_chunks(), headers=_XML_HEADERS
        )
        assert resp.status == 201
        stored = await props.get_properties(CollectionPath(path="/chunked"))
        assert stored[PropertyTag(DAV, DavProp.DISPLAYNAME)] == "Chunked"


async def test_caldav_ordinary_extended_mkcol_rejects_calendar_only_props() -> None:
    """Creating an ordinary collection on CalDavRouter via extended MKCOL rejects calendar-only props."""
    store = MemoryStore()
    app = create_caldav_app(store, default_user="alice")
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        b"<D:set><D:prop>"
        b"<D:resourcetype><D:collection/></D:resourcetype>"
        b"<C:calendar-description>Not a calendar</C:calendar-description>"
        b"</D:prop></D:set></D:mkcol>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/ordinary/", data=body, headers=_XML_HEADERS
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.tag == "{DAV:}mkcol-response"
        assert await store.collection_exists(CollectionPath(path="/ordinary")) is False


@pytest.mark.parametrize(
    "bad_resourcetype",
    [
        b"<D:collection/><D:collection/>",
        b"<D:collection>junk</D:collection>",
        b"<D:collection><D:extra/></D:collection>",
    ],
)
async def test_extended_mkcol_rejects_duplicate_or_nonempty_resourcetype_children(
    bad_resourcetype: bytes,
) -> None:
    """Duplicate or non-empty child elements inside DAV:resourcetype fail with valid-resourcetype."""
    store = MemoryWebDavStore()
    app = create_webdav_app(store)
    body = (
        b'<?xml version="1.0" encoding="utf-8"?>'
        b'<D:mkcol xmlns:D="DAV:"><D:set><D:prop>'
        b"<D:resourcetype>" + bad_resourcetype + b"</D:resourcetype>"
        b"</D:prop></D:set></D:mkcol>"
    )
    async with TestClient(TestServer(app)) as client:
        resp = await client.request(
            "MKCOL", "/bad-rt/", data=body, headers=_XML_HEADERS
        )
        assert resp.status == 403
        root = ET.fromstring(await resp.read())
        assert root.tag == "{DAV:}mkcol-response"
        assert root.find(f".//{qname(DAV, DavError.VALID_RESOURCETYPE)}") is not None
        assert await store.get_collection_meta(CollectionPath(path="/bad-rt")) is None
