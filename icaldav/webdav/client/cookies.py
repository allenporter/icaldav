"""Per-client cookies for requests on a shared `aiohttp.ClientSession`."""

from __future__ import annotations

import aiohttp
from aiohttp import ClientHandlerType, ClientMiddlewareType

from icaldav.webdav.protocol import HttpHeader


def isolate_cookies(session: aiohttp.ClientSession) -> tuple[ClientMiddlewareType, ...]:
    """Return middlewares for `session` that replace its cookie jar with a separate one.

    A default `Cookie` header of the session and its own middlewares are kept, but a
    `Cookie` header passed to a single request is dropped. With a `DummyCookieJar`, no
    cookies are stored and all `Cookie` headers are kept.
    """
    if isinstance(session.cookie_jar, aiohttp.DummyCookieJar):
        return tuple(session._middlewares)
    jar = aiohttp.CookieJar(
        unsafe=session.cookie_jar.unsafe, quote_cookie=session.cookie_jar.quote_cookie
    )

    async def use_own_cookies(
        request: aiohttp.ClientRequest, handler: ClientHandlerType
    ) -> aiohttp.ClientResponse:
        # aiohttp has already merged the session's cookies into this header.
        request.headers.popall(HttpHeader.COOKIE, None)
        if default := session.headers.getall(HttpHeader.COOKIE, ()):
            request.headers[HttpHeader.COOKIE] = "; ".join(default)
        request.update_cookies(jar.filter_cookies(request.url))
        response = await handler(request)
        if raw_cookies := response._raw_cookie_headers:
            jar.update_cookies_from_headers(raw_cookies, response.url)
            # aiohttp adds the raw headers to the session's jar after the middlewares.
            # `response.cookies` is parsed from them on first access.
            _ = response.cookies
            response._raw_cookie_headers = None
        return response

    # Per-request middlewares replace the session's own, which have no public property.
    return (use_own_cookies, *session._middlewares)
