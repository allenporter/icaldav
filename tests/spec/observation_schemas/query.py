"""Strict observation payload schemas for QUERY invariants (`I-QUERY-001` .. `I-QUERY-016`)."""

from __future__ import annotations

from typing import Annotated, Literal, TypedDict

from pydantic import AfterValidator, with_config

from .common import (
    STRICT_CONFIG,
    CheckObservationSchema,
    MatchedReportsResp,
    UnchangedAfter,
    schema,
)


def _check_ics_property_triple(
    value: list[str | dict[str, list[str]]],
) -> list[str | dict[str, list[str]]]:
    if (
        len(value) != 3
        or not isinstance(value[0], str)
        or not isinstance(value[1], dict)
        or not isinstance(value[2], str)
    ):
        raise ValueError(
            "Expected 3-element [name: str, params: dict[str, list[str]], value: str]"
        )
    return value


def _check_freebusy_entry(
    value: list[str | list[str]],
) -> list[str | list[str]]:
    if (
        len(value) != 2
        or not isinstance(value[0], str)
        or not isinstance(value[1], list)
    ):
        raise ValueError("Expected 2-element [fbtype: str, periods: list[str]]")
    return value


_IcsPropertyTriple = Annotated[
    list[str | dict[str, list[str]]], AfterValidator(_check_ics_property_triple)
]
_FreebusyEntry = Annotated[list[str | list[str]], AfterValidator(_check_freebusy_entry)]


class _QueryEntryPayload(TypedDict, total=False):
    href: str
    ok_props: dict[str, str]
    direct_statuses: list[int | str]
    duplicate_ok_props: list[str]
    non_200_propstat_count: int
    not_found_props: list[str]
    other_propstat_statuses: list[int]
    propstat_count: int


class _QueryExpandedResponsePayload(TypedDict, total=False):
    href: str
    status: int
    ok_props: list[str]


class _QueryComponentPayload(TypedDict, total=False):
    comp: str
    dtstart: str | None
    forbidden_props: list[str]
    has_range_param: bool
    has_tzid_param: bool
    has_value_date_mismatch: bool
    has_value_date_param: bool
    recurrence_id: str | None
    summary: str
    temporal_values: list[str]


class _QueryExpectedInstancePayload(TypedDict, total=False):
    comp: str
    dtstart: str | None
    is_initial: bool
    is_recurring: bool
    recurrence_id: str | None
    summary: str


class _QueryOverridePayload(TypedDict, total=False):
    comp: str
    range: list[str]
    recurrence_id: str
    summary: str


class _IcsTreeNode(TypedDict):
    name: str
    properties: list[_IcsPropertyTriple]
    components: list[_IcsTreeNode]


@with_config(STRICT_CONFIG)
class _Query001Op(TypedDict, total=False):
    expected_values: dict[str, dict[str, str]]
    requested_hrefs: list[str]
    requested_props: list[str]


@with_config(STRICT_CONFIG)
class _QueryEntriesResp(TypedDict, total=False):
    entries: list[_QueryEntryPayload]
    status: int


@with_config(STRICT_CONFIG)
class _Query002Op(TypedDict, total=False):
    missing_hrefs: list[str]
    out_of_scope_hrefs: list[str]
    valid_hrefs: list[str]


@with_config(STRICT_CONFIG)
class _QueryMatchedResp(TypedDict, total=False):
    body: str | bytes
    matched_hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Query003Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["depth_zero_collection", "filter_match"]


@with_config(STRICT_CONFIG)
class _Query004Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["invalid_range", "valid_range"]


@with_config(STRICT_CONFIG)
class _Query005Op(TypedDict, total=False):
    expected_child_props: dict[str, list[str]]
    expected_expanded_hrefs: list[str]
    kind: Literal[
        "expand_denied", "expand_success", "invalid_request", "supported_report_set"
    ]


@with_config(STRICT_CONFIG)
class _Query005Resp(TypedDict, total=False):
    expanded_response_hrefs: list[str]
    expanded_responses: list[_QueryExpandedResponsePayload]
    leaked_ok_props: list[str]
    remaining_hrefs: list[str]
    status: int
    supported_reports: list[str]
    target_status: int


@with_config(STRICT_CONFIG)
class _Query006Op(TypedDict, total=False):
    collation: str | None
    expected_hrefs: list[str]
    kind: Literal["collation_match", "unsupported_collation"]
    negate_condition: bool


@with_config(STRICT_CONFIG)
class _Query007Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "invalid_timezone", "invalid_timezone_xml", "timezone_query_resolution"
    ]


@with_config(STRICT_CONFIG)
class _Query008Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["invalid_filter", "valid_filter"]


@with_config(STRICT_CONFIG)
class _Query009Op(TypedDict, total=False):
    expected_200_props: dict[str, str]
    expected_404_props: list[str]
    expected_href: str


@with_config(STRICT_CONFIG)
class _Query010Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "ordinary_collection_report",
        "supported_report_set_collection",
        "supported_report_set_resource",
    ]


@with_config(STRICT_CONFIG)
class _Query011Op(TypedDict, total=False):
    bare_allprop: bool
    kind: Literal[
        "allprop_exclusion",
        "collation_set_prop",
        "propname",
        "protected_property_rejection",
    ]
    prop_tag: str
    property_tag: str
    supports_text_match_report: bool


@with_config(STRICT_CONFIG)
class _Query011Resp(TypedDict, total=False):
    collations: list[str]
    error_conditions: list[str]
    invalid_children: list[str]
    prop_status: int
    returned_200_tags: list[str]
    root_attrs: dict[str, str]
    status: int


@with_config(STRICT_CONFIG)
class _Query012Op(TypedDict, total=False):
    expected_ics: str
    expected_tree: _IcsTreeNode | None
    kind: Literal["full_object", "invalid_subset", "subset"]


@with_config(STRICT_CONFIG)
class _Query012Resp(TypedDict, total=False):
    ics: str
    missing_colon_props: list[str]
    status: int
    tree: _IcsTreeNode | None


@with_config(STRICT_CONFIG)
class _Query013Op(TypedDict, total=False):
    expected_instances: list[_QueryExpectedInstancePayload]
    kind: Literal["expand", "expansion_limit", "invalid_temporal"]


@with_config(STRICT_CONFIG)
class _Query013Resp(TypedDict, total=False):
    components: list[_QueryComponentPayload]
    error_conditions: list[str]
    has_vtimezone: bool
    status: int


@with_config(STRICT_CONFIG)
class _Query014Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "leaf_calendar_multiget_invalid_href",
        "leaf_calendar_multiget_valid",
        "leaf_calendar_query",
    ]


@with_config(STRICT_CONFIG)
class _Query014Resp(TypedDict, total=False):
    matched_hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Query015Op(TypedDict, total=False):
    expect_vtimezone: bool
    expected_freebusy: list[_FreebusyEntry]
    expected_masters: list[str]
    expected_other_props: list[list[str]]
    expected_overrides: list[_QueryOverridePayload]
    kind: Literal["limit_freebusy_set", "limit_recurrence_set"]


@with_config(STRICT_CONFIG)
class _Query015Resp(TypedDict, total=False):
    freebusy: list[_FreebusyEntry]
    has_vtimezone: bool
    masters: list[str]
    other_props: list[list[str]]
    overrides: list[_QueryOverridePayload]
    status: int


@with_config(STRICT_CONFIG)
class _Query016Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["non_standard_filter"]


@with_config(STRICT_CONFIG)
class _Query017Op(TypedDict, total=False):
    expect_empty_values: bool
    expected_found_hrefs: list[str]
    expected_missing_hrefs: list[str]
    forbidden_tags: list[str]
    kind: Literal["allprop_or_propname", "invalid_selector_or_empty_hrefs"]


@with_config(STRICT_CONFIG)
class _Query018Op(TypedDict, total=False):
    kind: Literal["supported_attrs", "unsupported_attrs"]


@with_config(STRICT_CONFIG)
class _Query018Resp(TypedDict, total=False):
    error_tag: str | None
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "query_multiget_depth_and_prop_projection": schema(
        operation=_Query001Op, response=_QueryEntriesResp
    ),
    "query_multiget_scoping_and_error_format": schema(
        operation=_Query002Op, response=_QueryEntriesResp
    ),
    "query_calendar_depth_and_filters": schema(
        operation=_Query003Op, response=_QueryMatchedResp
    ),
    "query_calendar_time_range_semantics": schema(
        operation=_Query004Op, response=_QueryMatchedResp
    ),
    "query_expand_property_report": schema(
        operation=_Query005Op, response=_Query005Resp
    ),
    "query_text_match_collations": schema(
        operation=_Query006Op, response=_QueryMatchedResp
    ),
    "query_calendar_timezone_override": schema(
        operation=_Query007Op, response=_QueryMatchedResp
    ),
    "query_calendar_valid_filter_rules": schema(
        operation=_Query008Op, response=_QueryMatchedResp
    ),
    "query_calendar_requested_props": schema(
        operation=_Query009Op, response=_QueryEntriesResp
    ),
    "query_report_advertisement_and_ordinary_collections": schema(
        operation=_Query010Op, response=MatchedReportsResp
    ),
    "query_supported_collation_set": schema(
        operation=_Query011Op, response=_Query011Resp, after=UnchangedAfter
    ),
    "query_calendar_data_subsetting": schema(
        operation=_Query012Op, response=_Query012Resp
    ),
    "query_calendar_data_expand": schema(operation=_Query013Op, response=_Query013Resp),
    "query_leaf_resource_reports": schema(
        operation=_Query014Op, response=_Query014Resp
    ),
    "query_calendar_data_limit_sets": schema(
        operation=_Query015Op, response=_Query015Resp
    ),
    "query_non_standard_filter_policy": schema(
        operation=_Query016Op, response=_QueryMatchedResp
    ),
    "query_report_prop_selectors_and_hrefs": schema(
        operation=_Query017Op, response=_QueryEntriesResp
    ),
    "query_supported_calendar_data_attrs": schema(
        operation=_Query018Op, response=_Query018Resp
    ),
}
