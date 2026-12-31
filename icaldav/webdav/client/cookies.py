"""Per-client cookies for requests on a shared `aiohttp.ClientSession`."""

from __future__ import annotations

import aiohttp
from aiohttp import ClientHandlerType, ClientMiddlewareType

from icaldav.webdav.protocol import HttpHeader


def isolate_cookies(session: aiohttp.ClientSession) -> tuple[ClientMiddlewareType, ...]:
    """Return middlewares for `session` that replace its cookie jar with a separate one.

    A default `Cookie` header of the session and its own middlewares are kept.
    """
    jar = aiohttp.CookieJar(
        unsafe=session.cookie_jar.unsafe, quote_cookie=session.cookie_jar.quote_cookie
    )

    async def use_own_cookies(
        request: aiohttp.ClientRequest, handler: ClientHandlerType
    ) -> aiohttp.ClientResponse:
        # aiohttp has already merged the session's cookies into this header.
        request.headers.pop(HttpHeader.COOKIE, None)
        if default := session.headers.get(HttpHeader.COOKIE):
            request.headers[HttpHeader.COOKIE] = default
        request.update_cookies(jar.filter_cookies(request.url))
        response = await handler(request)
        jar.update_cookies_from_headers(
            response.headers.getall(HttpHeader.SET_COOKIE, []), response.url
        )
        return response

    # Per-request middlewares replace the session's own, which have no public property.
    return (use_own_cookies, *session._middlewares)
