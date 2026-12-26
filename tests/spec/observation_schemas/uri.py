"""Strict observation payload schemas for URI invariants (`I-URI-001`)."""

from __future__ import annotations

from typing import TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Uri001Op(TypedDict, total=False):
    expected_decoded: str
    expected_href: str
    expected_hrefs: list[str]
    expected_prefix: str
    expected_status: int


@with_config(STRICT_CONFIG)
class _Uri001Resp(TypedDict, total=False):
    href: str
    hrefs: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "uri_percent_encoding_roundtrip": schema(operation=_Uri001Op, response=_Uri001Resp),
}
