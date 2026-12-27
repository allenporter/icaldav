"""Strict observation payload schemas for CALPROP invariants (`I-CALPROP-001` .. `I-CALPROP-005`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import (
    STRICT_CONFIG,
    CheckObservationSchema,
    UnchangedAfter,
    schema,
)

_CalpropDataEntry = TypedDict(
    "_CalpropDataEntry", {"content-type": str, "version": str}, total=False
)


class _CalpropOpBase(TypedDict, total=False):
    bare_allprop: bool
    calprops: list[str]
    property_tag: str
    require_cannot_modify_error: bool


class _CalpropWritePrecondOp(_CalpropOpBase, total=False):
    expected_precondition: str
    is_calendar: bool
    method: str
    should_succeed: bool


class _CalpropRespBase(TypedDict, total=False):
    error_conditions: list[str]
    prop_status: int
    returned_200_tags: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _CalpropWriteAfter(TypedDict, total=False):
    dest_exists: bool
    src_exists: bool
    unchanged: bool


@with_config(STRICT_CONFIG)
class _Calprop001Op(_CalpropOpBase, total=False):
    action: str
    expected_text: str
    expected_xml_lang: str
    kind: Literal[
        "allprop_exclusion",
        "description_proppatch",
        "description_roundtrip",
        "protected_property_rejection",
    ]
    removed: bool


@with_config(STRICT_CONFIG)
class _Calprop001Resp(_CalpropRespBase, total=False):
    has_child_elements: bool
    text: str
    xml_lang: str | None


@with_config(STRICT_CONFIG)
class _Calprop002Op(_CalpropWritePrecondOp, total=False):
    expected_components: list[str]
    kind: Literal[
        "allprop_exclusion",
        "component_set_prop",
        "protected_property_rejection",
        "write_precondition",
    ]


@with_config(STRICT_CONFIG)
class _Calprop002Resp(_CalpropRespBase, total=False):
    components: list[str]
    non_comp_children: list[str]


@with_config(STRICT_CONFIG)
class _Calprop003Op(_CalpropWritePrecondOp, total=False):
    expected_entries: list[_CalpropDataEntry]
    kind: Literal[
        "allprop_exclusion",
        "protected_property_rejection",
        "supported_data_prop",
        "write_precondition",
    ]


@with_config(STRICT_CONFIG)
class _Calprop003Resp(_CalpropRespBase, total=False):
    entries: list[_CalpropDataEntry]
    invalid_children: list[str]


@with_config(STRICT_CONFIG)
class _Calprop004Op(_CalpropOpBase, total=False):
    expected_excluded_hrefs: list[str]
    expected_matched_hrefs: list[str]
    expected_tzid: str
    kind: Literal[
        "allprop_exclusion",
        "protected_property_rejection",
        "timezone_query_resolution",
        "timezone_write",
    ]
    valid: bool


@with_config(STRICT_CONFIG)
class _Calprop004Resp(_CalpropRespBase, total=False):
    matched_hrefs: list[str]
    returned_tzid: str
    vtimezone_count: int


@with_config(STRICT_CONFIG)
class _Calprop004After(TypedDict, total=False):
    persisted: bool
    unchanged: bool


@with_config(STRICT_CONFIG)
class _Calprop005Op(_CalpropWritePrecondOp, total=False):
    expected_size: int
    kind: Literal[
        "allprop_exclusion",
        "max_resource_size_prop",
        "protected_property_rejection",
        "write_precondition",
    ]


@with_config(STRICT_CONFIG)
class _Calprop005Resp(_CalpropRespBase, total=False):
    raw_value: str


@with_config(STRICT_CONFIG)
class _Calprop006Op(_CalpropWritePrecondOp, total=False):
    value_kind: Literal["utc_datetime", "positive_int"]
    expected_value: str
    kind: Literal[
        "allprop_exclusion",
        "limit_prop",
        "protected_property_rejection",
        "write_precondition",
    ]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "calprop_calendar_description": schema(
        operation=_Calprop001Op, response=_Calprop001Resp, after=UnchangedAfter
    ),
    "calprop_supported_component_set": schema(
        operation=_Calprop002Op, response=_Calprop002Resp, after=_CalpropWriteAfter
    ),
    "calprop_supported_calendar_data": schema(
        operation=_Calprop003Op, response=_Calprop003Resp, after=_CalpropWriteAfter
    ),
    "calprop_calendar_timezone": schema(
        operation=_Calprop004Op, response=_Calprop004Resp, after=_Calprop004After
    ),
    "calprop_max_resource_size": schema(
        operation=_Calprop005Op, response=_Calprop005Resp, after=_CalpropWriteAfter
    ),
    "calprop_calendar_limits": schema(
        operation=_Calprop006Op, response=_Calprop005Resp, after=_CalpropWriteAfter
    ),
}
