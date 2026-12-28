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
}
