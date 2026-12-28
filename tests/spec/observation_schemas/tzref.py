"""Strict observation payload schemas for RFC 7809 TZREF invariants (`I-TZREF-001` .. `I-TZREF-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, UnchangedAfter, schema


@with_config(STRICT_CONFIG)
class _Tzref001Op(TypedDict, total=False):
    bare_allprop: bool
    expected_tzid: str
    kind: Literal["timezone_id_allprop", "timezone_id_invalid", "timezone_id_sync"]
    removed: bool


@with_config(STRICT_CONFIG)
class _Tzref001Resp(TypedDict, total=False):
    error_conditions: list[str]
    prop_status: int
    returned_200_tags: list[str]
    status: int
    tz_prop_status: int
    tz_vtimezone_tzid: str | None
    tzid_has_child_elements: bool
    tzid_prop_status: int
    tzid_text: str | None


@with_config(STRICT_CONFIG)
class _Tzref002Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "query_timezone_id",
        "query_timezone_id_invalid",
        "query_timezone_mutual_exclusion",
    ]


@with_config(STRICT_CONFIG)
class _Tzref002Resp(TypedDict, total=False):
    error_conditions: list[str]
    matched_hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Tzref003Op(TypedDict, total=False):
    custom_tzids: list[str]
    header_value: Literal["T", "F"] | None
    kind: Literal["response_timezones", "response_timezones_invalid_header"]
    standard_tzids: list[str]


@with_config(STRICT_CONFIG)
class _Tzref003Resp(TypedDict, total=False):
    returned_vtimezone_tzids: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Tzref004Op(TypedDict, total=False):
    kind: Literal["request_nonstandard_vtimezone", "request_omit_standard_vtimezone"]


@with_config(STRICT_CONFIG)
class _Tzref004Resp(TypedDict, total=False):
    error_conditions: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Tzref005Op(TypedDict, total=False):
    bare_allprop: bool
    expected_urls: list[str]
    is_calendar_home: bool
    kind: Literal[
        "options_capability",
        "timezone_service_set",
        "timezone_service_set_allprop",
    ]


@with_config(STRICT_CONFIG)
class _Tzref005Resp(TypedDict, total=False):
    dav_tokens: list[str]
    prop_status: int
    returned_200_tags: list[str]
    service_urls: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "tzref_calendar_timezone_id": schema(
        operation=_Tzref001Op,
        response=_Tzref001Resp,
        after=UnchangedAfter,
    ),
    "tzref_query_timezone_id": schema(
        operation=_Tzref002Op,
        response=_Tzref002Resp,
    ),
    "tzref_response_timezones": schema(
        operation=_Tzref003Op,
        response=_Tzref003Resp,
    ),
    "tzref_request_timezones": schema(
        operation=_Tzref004Op,
        response=_Tzref004Resp,
    ),
    "tzref_discovery_and_service_set": schema(
        operation=_Tzref005Op,
        response=_Tzref005Resp,
    ),
}
