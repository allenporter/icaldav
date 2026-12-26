"""Server discovery handler for /.well-known/caldav (RFC 6764 §5)."""

from collections.abc import Awaitable, Callable

from aiohttp import web

from icaldav.webdav.engine.paths import normalize_base_path


def make_well_known_handler(
    base_path: str = "",
) -> Callable[[web.Request], Awaitable[web.Response]]:
    """Return a handler redirecting `/.well-known/caldav` to `<base_path>/`."""
    target = f"{normalize_base_path(base_path)}/"

    async def _handle_well_known(request: web.Request) -> web.Response:
        del request
        raise web.HTTPMovedPermanently(location=target)

    return _handle_well_known


async def handle_well_known(request: web.Request) -> web.Response:
    """Redirect `/.well-known/caldav` discovery requests to `'/'`."""
    del request
    raise web.HTTPMovedPermanently(location="/")
