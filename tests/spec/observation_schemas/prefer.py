"""Strict observation payload schemas for RFC 8144 Prefer invariants (`I-PREFER-001` .. `I-PREFER-004`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Prefer001Op(TypedDict, total=False):
    expect_zero_propstat_fallback: bool
    expected_preserved_propstat_statuses: list[int]
    expected_resource_level_404_hrefs: list[str]
    kind: Literal["minimal_multistatus", "non_207_report_unaffected"]


@with_config(STRICT_CONFIG)
class _Prefer001Resp(TypedDict, total=False):
    has_404_propstat: bool
    has_empty_200_propstat: bool
    has_response_level_200_status: bool
    preference_applied: str | None
    preserved_propstat_statuses: list[int]
    resource_level_404_hrefs: list[str]
    status: int
    zero_propstat_without_status: bool


@with_config(STRICT_CONFIG)
class _Prefer002Op(TypedDict, total=False):
    kind: Literal[
        "minimal_mkcol_or_mkcalendar",
        "minimal_proppatch_failure",
        "minimal_proppatch_success",
    ]


@with_config(STRICT_CONFIG)
class _Prefer002Resp(TypedDict, total=False):
    body_is_empty: bool
    preference_applied: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Prefer003Op(TypedDict, total=False):
    expected_body: str
    expected_content_location: str
    expected_status: Literal[200, 201]
    kind: Literal[
        "return_representation_412_existing",
        "return_representation_412_missing",
        "return_representation_success",
    ]


@with_config(STRICT_CONFIG)
class _Prefer003Resp(TypedDict, total=False):
    body: str
    content_location: str | None
    etag: str | None
    preference_applied: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Prefer004Op(TypedDict, total=False):
    expected_child_hrefs: list[str]
    kind: Literal[
        "depth_noroot_combined_minimal",
        "depth_noroot_depth0_ignored",
        "depth_noroot_depth1",
    ]
    root_href: str


@with_config(STRICT_CONFIG)
class _Prefer004Resp(TypedDict, total=False):
    has_404_propstat: bool
    preference_applied: str | None
    response_hrefs: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "prefer_return_minimal_multistatus": schema(
        operation=_Prefer001Op,
        response=_Prefer001Resp,
    ),
    "prefer_return_minimal_mutations": schema(
        operation=_Prefer002Op,
        response=_Prefer002Resp,
    ),
    "prefer_return_representation": schema(
        operation=_Prefer003Op,
        response=_Prefer003Resp,
    ),
    "prefer_depth_noroot": schema(
        operation=_Prefer004Op,
        response=_Prefer004Resp,
    ),
}
