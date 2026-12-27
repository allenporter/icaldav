"""Strict observation payload schemas for PUT invariants (`I-PUT-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Put001Before(TypedDict, total=False):
    dead_props: dict[str, str]


@with_config(STRICT_CONFIG)
class _Put001Op(TypedDict, total=False):
    existed: bool
    expected_body: str
    kind: Literal[
        "put_create_and_replace",
        "put_existing_collection",
        "put_missing_parent",
    ]


@with_config(STRICT_CONFIG)
class _Put001Resp(TypedDict, total=False):
    status: int


@with_config(STRICT_CONFIG)
class _Put001After(TypedDict, total=False):
    dead_props: dict[str, str]
    get_body: str
    get_status: int
    parent_exists: bool
    target_exists: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "put_resource_and_collection_semantics": schema(
        before=_Put001Before,
        operation=_Put001Op,
        response=_Put001Resp,
        after=_Put001After,
    ),
}
