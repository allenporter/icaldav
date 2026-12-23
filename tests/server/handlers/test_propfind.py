"""Unit tests for server PROPFIND handlers."""

import pytest

from tests.conftest import TestHttpClient


async def test_root_propfind_autodiscovery(server_client: TestHttpClient) -> None:
    """Test PROPFIND / root autodiscovery endpoint."""
    resp = await server_client.request("PROPFIND", "/")
    assert resp.status == 207
    xml_text = await resp.text()
    assert "current-user-principal" in xml_text
    assert "calendar-home-set" in xml_text


async def test_propfind_collection_depths(server_client: TestHttpClient) -> None:
    """Test PROPFIND on collection with Depth 0 vs Depth 1."""
    # Depth 0 returns collection node only
    resp_d0 = await server_client.request("PROPFIND", "/work", headers={"Depth": "0"})
    assert resp_d0.status == 207

    # Depth 1 returns collection and items
    resp_d1 = await server_client.request("PROPFIND", "/work", headers={"Depth": "1"})
    assert resp_d1.status == 207


async def test_propfind_individual_resource(server_client: TestHttpClient) -> None:
    """Test PROPFIND query on an individual calendar object resource."""
    # Non-existent resource returns 404
    pf_resp = await server_client.request("PROPFIND", "/work/missing.ics")
    assert pf_resp.status == 404

    # Upload resource
    ics_payload = (
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:999\r\nEND:VEVENT\r\nEND:VCALENDAR"
    )
    await server_client.put("/work/event999.ics", data=ics_payload)

    # PROPFIND existing resource returns 207 Multi-Status XML
    pf_resp = await server_client.request("PROPFIND", "/work/event999.ics")
    assert pf_resp.status == 207
    xml_text = await pf_resp.text()
    assert "/work/event999.ics" in xml_text
    assert "getetag" in xml_text


async def test_propfind_404_propstat_grouping(server_client: TestHttpClient) -> None:
    """Test PROPFIND with requested <d:prop> grouping 200 OK and 404 Not Found propstats."""
    propfind_xml = b"""<?xml version="1.0"?>
<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">
    <d:prop>
        <d:resourcetype/>
        <d:unsupported_custom_property/>
    </d:prop>
</d:propfind>"""

    resp = await server_client.request("PROPFIND", "/work", data=propfind_xml)
    assert resp.status == 207
    xml_text = await resp.text()
    assert "HTTP/1.1 200 OK" in xml_text
    assert "HTTP/1.1 404 Not Found" in xml_text
    assert "unsupported_custom_property" in xml_text


@pytest.mark.parametrize("target", ["/", "/work/", "/work/event.ics"])
@pytest.mark.parametrize("bad_depth", ["garbage", "2"])
async def test_propfind_invalid_depth_returns_400(
    server_client: TestHttpClient, target: str, bad_depth: str
) -> None:
    """PROPFIND rejects invalid Depth headers with 400 Bad Request instead of swallowing them."""
    resp = await server_client.request("PROPFIND", target, headers={"Depth": bad_depth})
    assert resp.status == 400
