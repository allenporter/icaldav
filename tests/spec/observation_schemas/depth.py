"""Strict observation payload schemas for PROPFIND and Depth invariants (`I-PROPFIND-004`, `I-DEPTH-001`..`004`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _PropfindDepthOp(TypedDict, total=False):
    depth0_hrefs: list[str]
    depth1_hrefs: list[str]
    expected_all_hrefs: list[str]
    kind: Literal["collection_infinity", "collection_omitted"]


@with_config(STRICT_CONFIG)
class _PropfindDepthResp(TypedDict, total=False):
    body: str
    hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _LeafDepthIgnoreOp(TypedDict, total=False):
    baseline_hrefs: list[str]
    baseline_status: int
    depth: str
    kind: Literal["leaf_ignore"]
    method: str


@with_config(STRICT_CONFIG)
class _WebDavMethodDepthOp(TypedDict, total=False):
    depth: str
    expected_status: int
    kind: Literal["collection_method_depth", "lock_depth"]
    method: str
    target_kind: str


@with_config(STRICT_CONFIG)
class _CalDavReportDepthOp(TypedDict, total=False):
    depth: str
    error_tag: str
    expected_hrefs: list[str]
    expected_status: int
    kind: Literal["caldav_depth_default_zero", "caldav_multiget_ignore_depth"]
    method: str
    target_kind: str


@with_config(STRICT_CONFIG)
class _DepthZeroReportOp(TypedDict, total=False):
    depth: str
    error_tag: str
    expected_status: int
    kind: Literal["depth_zero_only_report"]
    method: str
    target_kind: str


@with_config(STRICT_CONFIG)
class _DepthResp(TypedDict, total=False):
    body: str
    hrefs: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "propfind_depth_infinity_and_omitted": schema(
        operation=_PropfindDepthOp, response=_PropfindDepthResp
    ),
    "leaf_depth_ignore": schema(operation=_LeafDepthIgnoreOp, response=_DepthResp),
    "webdav_method_depth": schema(operation=_WebDavMethodDepthOp, response=_DepthResp),
    "caldav_report_depth": schema(operation=_CalDavReportDepthOp, response=_DepthResp),
    "depth_zero_only_report": schema(operation=_DepthZeroReportOp, response=_DepthResp),
}
