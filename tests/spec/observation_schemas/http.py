"""Strict observation payload schemas for cross-method HTTP invariants (`I-HTTP-001`..`003`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _HttpAuthPrecedenceOp(TypedDict, total=False):
    expected_status: int
    kind: Literal["unauthenticated", "unauthorized", "authorized"]
    method: str


@with_config(STRICT_CONFIG)
class _HttpAuthPrecedenceResp(TypedDict, total=False):
    body: str
    cache_control: str | None
    status: int
    www_authenticate: str | None


@with_config(STRICT_CONFIG)
class _HttpUnexpectedBodyOp(TypedDict, total=False):
    expected_status: int
    kind: Literal["nonempty_body", "empty_body"]
    method: str


@with_config(STRICT_CONFIG)
class _HttpUnexpectedBodyResp(TypedDict, total=False):
    status: int


@with_config(STRICT_CONFIG)
class _HttpUnexpectedBodyAfter(TypedDict, total=False):
    state_unchanged: bool


@with_config(STRICT_CONFIG)
class _HttpCacheControlOp(TypedDict, total=False):
    kind: Literal["non_cacheable_method", "mkcalendar_no_cache"]
    method: str


@with_config(STRICT_CONFIG)
class _HttpCacheControlResp(TypedDict, total=False):
    cache_control: str | None
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "http_auth_precedence": schema(
        operation=_HttpAuthPrecedenceOp,
        response=_HttpAuthPrecedenceResp,
    ),
    "http_unexpected_body_415": schema(
        operation=_HttpUnexpectedBodyOp,
        response=_HttpUnexpectedBodyResp,
        after=_HttpUnexpectedBodyAfter,
    ),
    "http_non_cacheable_header": schema(
        operation=_HttpCacheControlOp,
        response=_HttpCacheControlResp,
    ),
}
