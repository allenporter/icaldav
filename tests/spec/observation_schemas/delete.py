"""Strict observation payload schemas for DELETE invariants (`I-DELETE-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Delete001Op(TypedDict, total=False):
    kind: Literal[
        "delete_collection",
        "delete_collection_blocked_atomic",
        "delete_missing",
        "delete_resource",
    ]


@with_config(STRICT_CONFIG)
class _Delete001Resp(TypedDict, total=False):
    status: int


@with_config(STRICT_CONFIG)
class _Delete001After(TypedDict, total=False):
    collection_exists: bool
    get_status: int
    head_status: int
    lock_active: bool
    member_exists: bool
    member_statuses: list[int]
    propfind_status: int
    sibling_exists: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "delete_semantics_and_atomicity": schema(
        operation=_Delete001Op, response=_Delete001Resp, after=_Delete001After
    ),
}
