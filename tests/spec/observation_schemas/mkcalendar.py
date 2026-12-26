"""Strict observation payload schemas for MKCALENDAR invariants (`I-MKCALENDAR-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Mkcalendar001Op(TypedDict, total=False):
    expected_error_tag: str | None
    expected_prop_status: int
    kind: Literal[
        "create_ok",
        "disallowed_location",
        "invalid_props_rollback",
        "mapped_target",
    ]


@with_config(STRICT_CONFIG)
class _Mkcalendar001Resp(TypedDict, total=False):
    cache_control: str | None
    error_tag: str | None
    has_allow: bool
    prop_status: int | None
    status: int


@with_config(STRICT_CONFIG)
class _Mkcalendar001After(TypedDict, total=False):
    exists: bool
    resourcetype: list[str]
    unchanged: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "mkcalendar_lifecycle_and_preconditions": schema(
        operation=_Mkcalendar001Op,
        response=_Mkcalendar001Resp,
        after=_Mkcalendar001After,
    ),
}
