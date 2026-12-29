"""Strict observation payload schemas for RFC 4331 WebDAV Quota invariants (`I-QUOTA-001` .. `I-QUOTA-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, UnchangedAfter, schema


@with_config(STRICT_CONFIG)
class _Quota001Op(TypedDict, total=False):
    kind: Literal[
        "quota_discovery_modes",
        "quota_protected",
        "quota_unlimited",
        "quota_values",
    ]
    min_used_bytes: int
    mode: Literal["allprop", "allprop_include", "propname"]
    quota_limit_bytes: int


@with_config(STRICT_CONFIG)
class _Quota001Resp(TypedDict, total=False):
    available_has_child_elements: bool
    available_status: int
    available_text: str | None
    error_conditions: list[str]
    prop_status: int
    returned_200_tags: list[str]
    status: int
    used_has_child_elements: bool
    used_status: int
    used_text: str | None


@with_config(STRICT_CONFIG)
class _Quota002Op(TypedDict, total=False):
    kind: Literal[
        "quota_exceeded_rejection",
        "quota_zero_overwrite_allowed",
        "sufficient_disk_space_rejection",
    ]


@with_config(STRICT_CONFIG)
class _Quota002Resp(TypedDict, total=False):
    error_conditions: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Quota002After(TypedDict, total=False):
    available_bytes: int
    unchanged: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "quota_properties": schema(
        operation=_Quota001Op,
        response=_Quota001Resp,
        after=UnchangedAfter,
    ),
    "quota_enforcement": schema(
        operation=_Quota002Op,
        response=_Quota002Resp,
        after=_Quota002After,
    ),
}
