"""Unit tests for server collection handlers (MKCALENDAR)."""

from icaldav.store.memory import MemoryStore
from tests.conftest import TestHttpClient


async def test_mkcalendar_create_collection(
    server_client: TestHttpClient, memory_store: MemoryStore
) -> None:
    """Test MKCALENDAR handler creates a collection."""
    resp = await server_client.request("MKCALENDAR", "/newcal")
    assert resp.status == 201
    assert await memory_store.collection_exists("newcal") is True


async def test_mkcalendar_duplicate_collection(server_client: TestHttpClient) -> None:
    """Test MKCALENDAR returns 405 when collection already exists."""
    resp = await server_client.request("MKCALENDAR", "/work")
    assert resp.status == 201
    resp_dup = await server_client.request("MKCALENDAR", "/work")
    assert resp_dup.status == 405


async def test_collection_proppatch(server_client: TestHttpClient) -> None:
    """Test PROPPATCH on calendar collections."""
    # PROPPATCH on non-existent collection returns 404
    patch_body = (
        '<?xml version="1.0"?>'
        '<D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
        "<D:set><D:prop><D:displayname>Work Team Calendar</D:displayname></D:prop></D:set>"
        "</D:propertyupdate>"
    )
    resp_404 = await server_client.request("PROPPATCH", "/work", data=patch_body)
    assert resp_404.status == 404

    # Create collection
    assert (await server_client.request("MKCALENDAR", "/work")).status == 201

    # PROPPATCH sets displayname
    resp_207 = await server_client.request("PROPPATCH", "/work", data=patch_body)
    assert resp_207.status == 207
    assert "200 OK" in await resp_207.text()

    # PROPFIND discovers new displayname
    propfind_resp = await server_client.request(
        "PROPFIND", "/work", headers={"Depth": "0"}
    )
    assert propfind_resp.status == 207
    assert "Work Team Calendar" in await propfind_resp.text()
