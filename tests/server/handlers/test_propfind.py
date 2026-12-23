"""Unit tests for server PROPFIND handlers."""

import xml.etree.ElementTree as ET

import pytest
from aiohttp.test_utils import TestClient, TestServer

from icaldav.server.router import create_app
from icaldav.store.memory import MemoryStore
from icaldav.xml.codec import MAX_XML_DEPTH
from icaldav.xml.namespaces import CALDAV, DAV, CalDavReport, DavProp, DavReport, qname


@pytest.mark.asyncio
async def test_root_propfind_autodiscovery() -> None:
    """Test PROPFIND / root autodiscovery endpoint."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/")
        assert resp.status == 207
        xml_text = await resp.text()
        assert "current-user-principal" in xml_text
        assert "calendar-home-set" in xml_text


@pytest.mark.asyncio
async def test_propfind_collection_depths() -> None:
    """Test PROPFIND on collection with Depth 0 vs Depth 1."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # Depth 0 returns collection node only
        resp_d0 = await client.request("PROPFIND", "/work", headers={"Depth": "0"})
        assert resp_d0.status == 207

        # Depth 1 returns collection and items
        resp_d1 = await client.request("PROPFIND", "/work", headers={"Depth": "1"})
        assert resp_d1.status == 207


@pytest.mark.asyncio
async def test_propfind_individual_resource() -> None:
    """Test PROPFIND query on an individual calendar object resource."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        # Non-existent resource returns 404
        pf_resp = await client.request("PROPFIND", "/work/missing.ics")
        assert pf_resp.status == 404

        # Upload resource
        ics_payload = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:999\r\nEND:VEVENT\r\nEND:VCALENDAR"
        )
        await client.put("/work/event999.ics", data=ics_payload)

        # PROPFIND existing resource returns 207 Multi-Status XML
        pf_resp = await client.request("PROPFIND", "/work/event999.ics")
        assert pf_resp.status == 207
        xml_text = await pf_resp.text()
        assert "/work/event999.ics" in xml_text
        assert "getetag" in xml_text


@pytest.mark.asyncio
async def test_propfind_404_propstat_grouping() -> None:
    """Test PROPFIND with requested <d:prop> grouping 200 OK and 404 Not Found propstats."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    propfind_xml = b"""<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:prop>
        <d:resourcetype/>
        <d:unsupported_custom_property/>
    </d:prop>
</d:propfind>"""

    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/work", data=propfind_xml)
        assert resp.status == 207
        xml_text = await resp.text()
        assert "HTTP/1.1 200 OK" in xml_text
        assert "HTTP/1.1 404 Not Found" in xml_text
        assert "unsupported_custom_property" in xml_text


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["/", "/work/", "/work/event.ics"])
@pytest.mark.parametrize("bad_depth", ["garbage", "2"])
async def test_propfind_invalid_depth_returns_400(target: str, bad_depth: str) -> None:
    """PROPFIND rejects invalid Depth headers with 400 Bad Request instead of swallowing them."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", target, headers={"Depth": bad_depth})
        assert resp.status == 400


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("bad_body", "expected_text"),
    [
        (
            b'<!DOCTYPE d:propfind><d:propfind xmlns:d="DAV:"><d:allprop/></d:propfind>',
            "DOCTYPE",
        ),
        (
            (b"<a>" * (MAX_XML_DEPTH + 1)) + (b"</a>" * (MAX_XML_DEPTH + 1)),
            "nesting depth",
        ),
        (b"<unclosed", "Invalid XML"),
    ],
    ids=["doctype", "excessive-depth", "malformed-xml"],
)
async def test_propfind_rejects_unsafe_or_malformed_xml_with_400(
    bad_body: bytes,
    expected_text: str,
) -> None:
    """PROPFIND rejects DOCTYPE, excessive nesting depth, and invalid XML with 400."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    async with TestClient(TestServer(app)) as client:
        resp = await client.request("PROPFIND", "/work/", data=bad_body)
        assert resp.status == 400
        assert expected_text in await resp.text()


_ALLPROP_BODY = (
    b'<?xml version="1.0"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>'
)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "body"),
    [
        ("/", _ALLPROP_BODY),
        ("/principals/user/", _ALLPROP_BODY),
        ("/work/", _ALLPROP_BODY),
        ("/work/e1.ics", _ALLPROP_BODY),
        ("/work/", b""),
    ],
    ids=["root", "principal", "calendar", "resource", "calendar-empty-body"],
)
async def test_propfind_allprop_returns_only_200_propstat(
    target: str,
    body: bytes,
) -> None:
    """RFC 4918 §9.1: allprop and empty-body PROPFIND return only 200 OK propstats (no 404)."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    ics_payload = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:allprop-1\r\nEND:VEVENT\r\nEND:VCALENDAR"
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201
        assert (await client.put("/work/e1.ics", data=ics_payload)).status == 201

        resp = await client.request(
            "PROPFIND", target, data=body, headers={"Depth": "0"}
        )
        assert resp.status == 207
        root = ET.fromstring(await resp.read())
        responses = root.findall(qname(DAV, "response"))
        assert len(responses) == 1
        propstats = responses[0].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in propstats] == [
            "HTTP/1.1 200 OK"
        ]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target", "expected_reports"),
    [
        ("/", [qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)]),
        ("/principals/user/", [qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH)]),
        (
            "/work/",
            [
                qname(DAV, DavReport.PRINCIPAL_PROPERTY_SEARCH),
                qname(DAV, DavReport.SYNC_COLLECTION),
                qname(CALDAV, CalDavReport.CALENDAR_QUERY),
                qname(CALDAV, CalDavReport.CALENDAR_MULTIGET),
                qname(CALDAV, CalDavReport.FREE_BUSY_QUERY),
            ],
        ),
    ],
    ids=["root", "principal", "calendar"],
)
async def test_propfind_supported_report_set_matches_implemented_reports(
    target: str,
    expected_reports: list[str],
) -> None:
    """DAV:supported-report-set omits unimplemented expand-property and root/principal sync-collection."""
    store = MemoryStore()
    app = create_app(store, default_user="user")
    srs_body = (
        b'<?xml version="1.0"?>'
        b'<D:propfind xmlns:D="DAV:"><D:prop><D:supported-report-set/></D:prop></D:propfind>'
    )
    expand_body = (
        b'<?xml version="1.0"?>'
        b'<D:expand-property xmlns:D="DAV:"><D:property name="owner"/></D:expand-property>'
    )
    async with TestClient(TestServer(app)) as client:
        assert (await client.request("MKCALENDAR", "/work/")).status == 201

        pf_resp = await client.request(
            "PROPFIND", target, data=srs_body, headers={"Depth": "0"}
        )
        assert pf_resp.status == 207
        root = ET.fromstring(await pf_resp.read())
        responses = root.findall(qname(DAV, "response"))
        assert len(responses) == 1
        propstats = responses[0].findall(qname(DAV, "propstat"))
        assert [ps.findtext(qname(DAV, "status")) for ps in propstats] == [
            "HTTP/1.1 200 OK"
        ]
        srs = propstats[0].find(
            f"{qname(DAV, 'prop')}/{qname(DAV, DavProp.SUPPORTED_REPORT_SET)}"
        )
        assert srs is not None
        supported_reports = list(srs)
        assert all(sr.tag == qname(DAV, "supported-report") for sr in supported_reports)
        assert all(
            len(sr) == 1 and sr[0].tag == qname(DAV, "report") and len(sr[0]) == 1
            for sr in supported_reports
        )
        assert sorted(sr[0][0].tag for sr in supported_reports) == sorted(
            expected_reports
        )

        expand_resp = await client.request("REPORT", target, data=expand_body)
        assert expand_resp.status == 400
