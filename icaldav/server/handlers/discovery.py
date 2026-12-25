"""Server discovery handler for /.well-known/caldav (RFC 6764 §5)."""

from aiohttp import web


async def handle_well_known(request: web.Request) -> web.Response:
    """Redirect `/.well-known/caldav` discovery requests to `'/'`."""
    del request
    raise web.HTTPMovedPermanently(location="/")
