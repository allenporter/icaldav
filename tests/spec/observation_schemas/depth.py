"""Strict observation payload schemas for Depth and PROPFIND infinity invariants."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _PropfindDepthOp(TypedDict, total=False):
    depth0_hrefs: list[str]
    depth1_hrefs: list[str]
    expected_all_hrefs: list[str]
    expected_href: str
    kind: Literal["collection_infinity", "collection_omitted", "leaf_ignores_depth"]


@with_config(STRICT_CONFIG)
class _PropfindDepthResp(TypedDict, total=False):
    body: str
    hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _CrossMethodDepthOp(TypedDict, total=False):
    baseline_hrefs: list[str]
    baseline_status: int
    depth: str
    error_tag: str
    expected_hrefs: list[str]
    expected_status: int
    kind: Literal["leaf_ignore", "method_depth"]
    method: str
    target_kind: str


@with_config(STRICT_CONFIG)
class _CrossMethodDepthResp(TypedDict, total=False):
    body: str
    hrefs: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "propfind_depth_infinity_and_omitted": schema(
        operation=_PropfindDepthOp, response=_PropfindDepthResp
    ),
    "cross_method_depth": schema(
        operation=_CrossMethodDepthOp, response=_CrossMethodDepthResp
    ),
}
