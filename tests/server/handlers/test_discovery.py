"""Unit tests for server discovery handlers."""

import pytest

from ..conftest import ServerTestClient


@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
@pytest.mark.parametrize("method", ["GET", "HEAD", "PROPFIND", "OPTIONS"])
async def test_well_known_caldav_redirect(
    client: ServerTestClient, path: str, method: str
) -> None:
    """/.well-known/caldav (with or without trailing slash) returns 301 redirect to /."""
    resp = await client.request(method, path, allow_redirects=False)
    assert resp.status == 301
    assert resp.headers["Location"] == "/"


@pytest.mark.parametrize("path", ["/.well-known/caldav", "/.well-known/caldav/"])
@pytest.mark.parametrize("method", ["PUT", "DELETE", "POST"])
async def test_well_known_caldav_rejects_writes(
    client: ServerTestClient, path: str, method: str
) -> None:
    """/.well-known/caldav (with or without trailing slash) returns 405 with Allow."""
    resp = await client.request(method, path)
    assert resp.status == 405
    assert resp.headers["Allow"] == "OPTIONS, GET, HEAD, PROPFIND"


async def test_options_allow_advertises_mkcol(client: ServerTestClient) -> None:
    """OPTIONS Allow header advertises MKCOL."""
    resp = await client.options("/")
    assert resp.status == 200
    methods = {m.strip() for m in resp.headers["Allow"].split(",")}
    assert "MKCOL" in methods
