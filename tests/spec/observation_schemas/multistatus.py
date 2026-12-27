"""Strict observation payload schema for Multi-Status shape and href uniqueness (`I-MULTISTATUS-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


class _MsPropstatPayload(TypedDict, total=False):
    prop_count: int
    statuses: list[str]


class _MsEntryPayload(TypedDict, total=False):
    hrefs: list[str]
    propstats: list[_MsPropstatPayload]
    statuses: list[str]


@with_config(STRICT_CONFIG)
class _MultistatusOp(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["multistatus_shape"]


@with_config(STRICT_CONFIG)
class _MultistatusResp(TypedDict, total=False):
    content_type: str
    entries: list[_MsEntryPayload]
    root_tag: str
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "multistatus_unique_hrefs": schema(
        operation=_MultistatusOp, response=_MultistatusResp
    ),
}
