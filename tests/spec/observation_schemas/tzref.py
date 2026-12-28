"""Strict observation payload schemas for RFC 7809 Time Zones by Reference invariants."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _TzRefDiscoveryOp(TypedDict, total=False):
    kind: Literal[
        "options_calendar_no_timezone",
        "timezone_service_set",
        "calendar_timezone_id_sync",
        "calendar_timezone_id_invalid",
    ]
    expected_hrefs: list[str]
    expected_tzid: str | None


@with_config(STRICT_CONFIG)
class _TzRefDiscoveryResp(TypedDict, total=False):
    status: int
    dav_tokens: list[str]
    hrefs: list[str]
    in_allprop: bool
    tzid: str | None
    has_vtimezone: bool
    has_valid_timezone_error: bool


@with_config(STRICT_CONFIG)
class _TzRefTransferOp(TypedDict, total=False):
    kind: Literal[
        "put_standard_without_vtimezone",
        "response_timezones_true",
        "response_timezones_false",
        "response_timezones_invalid",
    ]
    expect_custom_vtimezone: bool


@with_config(STRICT_CONFIG)
class _TzRefTransferResp(TypedDict, total=False):
    status: int
    has_standard_vtimezone: bool
    has_custom_vtimezone: bool


@with_config(STRICT_CONFIG)
class _TzRefQueryOp(TypedDict, total=False):
    kind: Literal[
        "query_timezone_id_match",
        "query_timezone_id_invalid",
        "query_timezone_and_id_conflict",
    ]
    expected_uids: list[str]


@with_config(STRICT_CONFIG)
class _TzRefQueryResp(TypedDict, total=False):
    status: int
    matched_uids: list[str]
    has_valid_timezone_error: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "tzref_discovery_and_properties": schema(
        operation=_TzRefDiscoveryOp,
        response=_TzRefDiscoveryResp,
    ),
    "tzref_request_and_response_timezones": schema(
        operation=_TzRefTransferOp,
        response=_TzRefTransferResp,
    ),
    "tzref_calendar_query_timezone_id": schema(
        operation=_TzRefQueryOp,
        response=_TzRefQueryResp,
    ),
}
