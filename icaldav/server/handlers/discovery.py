"""Server discovery handlers for OPTIONS and /.well-known/caldav.

RFC Reference:
    - RFC 4918 Section 9.10: OPTIONS Method.
    - RFC 4791 Section 5.1: CalDAV OPTIONS Response.
    - RFC 6764 Section 5: CalDAV Well-Known Service Discovery.
"""

from aiohttp import web


async def handle_options(request: web.Request) -> web.Response:
    """Handle OPTIONS request advertising WebDAV, CalDAV, and ACL capabilities."""
    headers = {
        "Allow": "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, COPY, MOVE, REPORT, MKCOL, MKCALENDAR, ACL, LOCK, UNLOCK",
        "DAV": "1, 2, calendar-access, access-control",
    }
    return web.Response(status=200, headers=headers)


async def handle_well_known(request: web.Request) -> web.Response:
    """Handle /.well-known/caldav discovery redirect."""
    raise web.HTTPMovedPermanently(location="/")
