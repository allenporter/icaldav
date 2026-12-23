"""Unit tests for server discovery handlers."""

from tests.conftest import ServerClientFactory


async def test_well_known_caldav_redirect(
    make_server_client: ServerClientFactory,
) -> None:
    """/.well-known/caldav returns 301 redirect to /."""
    client = await make_server_client()
    resp = await client.get("/.well-known/caldav", allow_redirects=False)
    assert resp.status == 301
    assert resp.headers["Location"] == "/"
