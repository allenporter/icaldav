"""Strict observation payload schemas for PROPFIND invariants (`I-PROPFIND-001` .. `I-PROPFIND-003`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


class _PropEntryPayload(TypedDict, total=False):
    tag: str
    text: str | None
    child_tags: list[str]


class _PropstatEntryPayload(TypedDict, total=False):
    status: int
    props: list[_PropEntryPayload]


@with_config(STRICT_CONFIG)
class _Propfind001Op(TypedDict, total=False):
    bare_allprop: bool
    expected_forbidden: list[str]
    expected_found: list[str]
    expected_href: str
    expected_not_found: list[str]
    kind: Literal["allprop_and_include", "explicit_prop", "invalid_request"]
    malformed_xml: bool
    must_include_200: list[str]
    must_include_403: list[str]
    must_include_404: list[str]
    must_omit_200: list[str]


@with_config(STRICT_CONFIG)
class _PropfindResp(TypedDict, total=False):
    content_type: str
    href: str
    propstats: list[_PropstatEntryPayload]
    status: int


@with_config(STRICT_CONFIG)
class _Propfind002Op(TypedDict, total=False):
    creationdate_optional: bool
    expected_href: str
    expected_not_found: list[str]
    get_content_length: str
    get_content_type: str
    get_last_modified: str
    kind: Literal[
        "copy_new_creationdate",
        "getcontentlength_protected",
        "header_parity",
        "move_creationdate",
    ]
    require_creationdate_tag: bool
    sibling_props: list[str]
    source_creationdate: str


@with_config(STRICT_CONFIG)
class _Propfind002Resp(TypedDict, total=False):
    content_type: str
    dest_creationdate: str
    href: str
    prop_statuses: dict[str, int]
    propstats: list[_PropstatEntryPayload]
    status: int


@with_config(STRICT_CONFIG)
class _Propfind003Op(TypedDict, total=False):
    expect_getetag: bool
    expected_displayname: str
    expected_href: str
    expected_resourcetype: list[str]
    get_etag: str
    kind: Literal["core_metadata", "propname"]
    must_include: list[str]
    must_omit: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "propfind_multistatus_and_grammar": schema(
        operation=_Propfind001Op, response=_PropfindResp
    ),
    "standard_live_metadata": schema(
        operation=_Propfind002Op, response=_Propfind002Resp
    ),
    "propfind_propname_and_core_metadata": schema(
        operation=_Propfind003Op, response=_PropfindResp
    ),
}
