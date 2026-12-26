"""Strict observation payload schemas for MKCOL invariants (`I-MKCOL-001` .. `I-MKCOL-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Mkcol001Op(TypedDict, total=False):
    expect_ordinary_collection: bool
    kind: Literal["already_mapped", "create", "denied"]


@with_config(STRICT_CONFIG)
class _Mkcol001Resp(TypedDict, total=False):
    cache_control: str
    error_tag: str
    status: int


@with_config(STRICT_CONFIG)
class _Mkcol001After(TypedDict, total=False):
    exists: bool
    members: list[str]
    resourcetype: list[str]


@with_config(STRICT_CONFIG)
class _Mkcol002Op(TypedDict, total=False):
    kind: Literal[
        "missing_ancestor",
        "nested_collection",
        "nested_ordinary_collection",
        "non_empty_body",
    ]


@with_config(STRICT_CONFIG)
class _Mkcol002Resp(TypedDict, total=False):
    cache_control: str
    status: int


@with_config(STRICT_CONFIG)
class _Mkcol002After(TypedDict, total=False):
    ancestor_created: bool
    exists: bool
    resourcetype: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "mkcol_creation_and_access": schema(
        operation=_Mkcol001Op, response=_Mkcol001Resp, after=_Mkcol001After
    ),
    "mkcol_ancestors_and_body_validation": schema(
        operation=_Mkcol002Op, response=_Mkcol002Resp, after=_Mkcol002After
    ),
}
