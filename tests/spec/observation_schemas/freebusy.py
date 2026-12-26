"""Strict observation payload schemas for FREEBUSY invariants (`I-FREEBUSY-001` .. `I-FREEBUSY-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, StatusOnlyResp, schema


class _FreebusyIntervalPayload(TypedDict, total=False):
    start: str
    end: str
    fbtype: str


@with_config(STRICT_CONFIG)
class _Freebusy001Op(TypedDict, total=False):
    expected_busy: list[_FreebusyIntervalPayload]
    kind: Literal["limit_exceeded", "open_time_range", "rollup"]
    query_end: str
    query_start: str


@with_config(STRICT_CONFIG)
class _Freebusy001Resp(TypedDict, total=False):
    body: str | bytes
    content_type: str
    error_tag: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Freebusy002Op(TypedDict, total=False):
    kind: Literal["denied_opacity", "invalid_request", "resource_forbidden"]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "free_busy_query_rollup_and_bounds": schema(
        operation=_Freebusy001Op, response=_Freebusy001Resp
    ),
    "free_busy_query_targets_and_errors": schema(
        operation=_Freebusy002Op, response=StatusOnlyResp
    ),
}
