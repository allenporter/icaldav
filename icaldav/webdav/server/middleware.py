"""aiohttp middlewares for WebDAV error translation, headers, and path validation."""

from __future__ import annotations

import errno
from collections.abc import Mapping

from aiohttp import web
from aiohttp.typedefs import Handler, Middleware

from icaldav.webdav.engine.paths import prefix_wire_href, strip_base_path_segments
from icaldav.webdav.protocol import (
    DAV,
    DavError,
    HttpHeader,
    HttpMethod,
    decode_wire_path_segments,
    encode_wire_href,
)
from icaldav.webdav.server.http import (
    REQUEST_SEGMENTS_KEY,
    REQUEST_TARGET_KEY,
    DavHttpError,
    DomainErrorMapper,
    dav_error_response,
)

# RFC 4918 §9.2/§9.3/§9.8-§9.11 and RFC 4791 §5.3.1: responses MUST NOT be cached.
_NON_CACHEABLE_CACHE_CONTROL: dict[str, str] = {
    HttpMethod.MKCOL: "no-store",
    HttpMethod.MKCALENDAR: "no-cache",
    HttpMethod.COPY: "no-store",
    HttpMethod.MOVE: "no-store",
    HttpMethod.LOCK: "no-cache",
    HttpMethod.UNLOCK: "no-cache",
    HttpMethod.PROPPATCH: "no-cache",
}

_CONTENT_LOCATION_METHODS: frozenset[HttpMethod] = frozenset(
    {
        HttpMethod.PROPFIND,
        HttpMethod.PROPPATCH,
        HttpMethod.REPORT,
        HttpMethod.LOCK,
    }
)


def _find_error_mapper(
    mappers: Mapping[type[Exception], DomainErrorMapper],
    exc_type: type[Exception],
) -> DomainErrorMapper | None:
    for cls in exc_type.__mro__:
        if issubclass(cls, Exception) and (mapper := mappers.get(cls)):
            return mapper
    return None


def _maybe_set_content_location(
    request: web.Request, response: web.StreamResponse, base_path: str
) -> None:
    """Emit RFC 4918 §5.2 `Content-Location` on 200/207 slashless collection responses."""
    if (
        response.status not in (200, 207)
        or request.method not in _CONTENT_LOCATION_METHODS
        or HttpHeader.CONTENT_LOCATION in response.headers
    ):
        return
    target = request.get(REQUEST_TARGET_KEY)
    if target is not None and target.is_collection and not target.has_trailing_slash:
        response.headers[HttpHeader.CONTENT_LOCATION] = encode_wire_href(
            prefix_wire_href(target.href, base_path)
        )


_EDQUOT: int | None = getattr(errno, "EDQUOT", None)


def _map_exception(
    err: Exception,
    mappers: Mapping[type[Exception], DomainErrorMapper],
    base_path: str,
) -> web.StreamResponse:
    if isinstance(err, OSError):
        if err.errno == errno.ENOSPC:
            return dav_error_response(DAV, DavError.SUFFICIENT_DISK_SPACE, status=507)
        if _EDQUOT is not None and err.errno == _EDQUOT:
            return dav_error_response(DAV, DavError.QUOTA_NOT_EXCEEDED, status=507)
    if (mapper := _find_error_mapper(mappers, type(err))) is not None:
        return mapper(err, base_path)
    raise err


def create_error_middleware(
    *,
    base_path: str = "",
    error_mappers: Mapping[type[Exception], DomainErrorMapper] | None = None,
) -> Middleware:
    """Translate `DavHttpError` and mapped domain errors, stamp `Cache-Control`, and emit `Content-Location`."""
    mappers = error_mappers or {}

    @web.middleware
    async def _error_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        cache_control = _NON_CACHEABLE_CACHE_CONTROL.get(request.method)
        try:
            response = await handler(request)
        except DavHttpError as err:
            response = err.to_response(base_path=base_path)
        except web.HTTPException as err:
            if cache_control is not None:
                err.headers.setdefault(HttpHeader.CACHE_CONTROL, cache_control)
            raise
        except Exception as err:
            response = _map_exception(err, mappers, base_path)
        if cache_control is not None:
            response.headers.setdefault(HttpHeader.CACHE_CONTROL, cache_control)
        _maybe_set_content_location(request, response, base_path)
        return response

    return _error_middleware


def create_path_validation_middleware(
    *,
    base_path: str = "",
    options_handler: Handler,
) -> Middleware:
    """Validate, single-decode, and strip `base_path` from `request.raw_path`.

    `options_handler` handles RFC 9110 `OPTIONS *` directly before aiohttp's
    `HTTPNotFound` short-circuit. Middleware registered *before* this middleware
    (error and auth) still runs, while middleware appended *after* it is
    bypassed for `OPTIONS *`.
    """

    @web.middleware
    async def _path_middleware(
        request: web.Request, handler: Handler
    ) -> web.StreamResponse:
        # Handle RFC 9110 OPTIONS * before aiohttp's HTTPNotFound short-circuit.
        if request.method == HttpMethod.OPTIONS and request.raw_path == "*":
            request[REQUEST_SEGMENTS_KEY] = ()
            return await options_handler(request)
        if isinstance(request.match_info.http_exception, web.HTTPException):
            return await handler(request)
        segments = decode_wire_path_segments(request.raw_path)
        if segments is None:
            cache_control = _NON_CACHEABLE_CACHE_CONTROL.get(request.method)
            headers: dict[str, str] | None = (
                {HttpHeader.CACHE_CONTROL: cache_control} if cache_control else None
            )
            raise DavHttpError(400, "Bad Request: Invalid path", headers=headers)
        stripped = strip_base_path_segments(segments, base_path)
        if stripped is None:
            raise DavHttpError(404, "Not Found")
        request[REQUEST_SEGMENTS_KEY] = tuple(stripped)
        return await handler(request)

    return _path_middleware
