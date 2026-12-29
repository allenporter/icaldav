"""Strict observation payload schemas for RFC 5995 POST Add-Member invariants (`I-ADDMEMBER-001` .. `I-ADDMEMBER-004`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _AddMember001Op(TypedDict, total=False):
    add_member_href: str
    collection_uri: str
    expected_body: str
    kind: Literal["post_add_member_create", "validate_add_member_uri"]


@with_config(STRICT_CONFIG)
class _AddMember001Resp(TypedDict, total=False):
    allow_header: str
    location: str
    status: int


@with_config(STRICT_CONFIG)
class _AddMember001After(TypedDict, total=False):
    get_body: str
    get_status: int


@with_config(STRICT_CONFIG)
class _AddMember002Op(TypedDict, total=False):
    collection_uri: str
    kind: Literal[
        "collection_add_member_prop",
        "non_collection_add_member_omitted",
    ]
    resource_kind: Literal["leaf_resource", "principal", "principal_collection"]


@with_config(STRICT_CONFIG)
class _AddMember002Resp(TypedDict, total=False):
    allprop_include_status: int
    in_allprop: bool
    in_propname: bool
    propfind_prop_status: int
    propfind_prop_xml: str
    proppatch_remove_error_xml: str
    proppatch_remove_status: int
    proppatch_set_error_xml: str
    proppatch_set_status: int


@with_config(STRICT_CONFIG)
class _AddMember003Op(TypedDict, total=False):
    expected_error_tag: str | None
    kind: Literal["put_post_precondition_parity"]
    scenario: Literal[
        "collection_if_match_failed",
        "invalid_calendar_data",
        "locked_no_token",
        "max_resource_size",
        "quota_exceeded",
        "uid_conflict",
        "unsupported_component",
    ]


@with_config(STRICT_CONFIG)
class _AddMember003Resp(TypedDict, total=False):
    post_body: str
    post_status: int
    put_body: str
    put_status: int


@with_config(STRICT_CONFIG)
class _AddMember003After(TypedDict, total=False):
    member_count_after: int
    member_count_before: int


@with_config(STRICT_CONFIG)
class _AddMember004Op(TypedDict, total=False):
    expected_properties: list[str]
    forbidden_properties: list[str]
    kind: Literal[
        "collection_supported_live_property_set",
        "non_collection_supported_live_property_set",
    ]
    resource_kind: Literal["leaf_resource", "principal"]


@with_config(STRICT_CONFIG)
class _AddMember004Resp(TypedDict, total=False):
    allprop_include_status: int
    in_allprop: bool
    in_propname: bool
    propfind_prop_status: int
    propfind_prop_xml: str
    proppatch_error_xml: str
    proppatch_status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "add_member_uri_and_post_creation": schema(
        operation=_AddMember001Op,
        response=_AddMember001Resp,
        after=_AddMember001After,
    ),
    "add_member_property_semantics": schema(
        operation=_AddMember002Op,
        response=_AddMember002Resp,
    ),
    "add_member_put_precondition_parity": schema(
        operation=_AddMember003Op,
        response=_AddMember003Resp,
        after=_AddMember003After,
    ),
    "supported_live_property_set_semantics": schema(
        operation=_AddMember004Op,
        response=_AddMember004Resp,
    ),
}
