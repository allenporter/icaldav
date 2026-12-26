"""Strict observation payload schemas for PROPPATCH invariants (`I-PROPPATCH-001` .. `I-PROPPATCH-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _ProppatchDeadPropsState(TypedDict, total=False):
    dead_props: dict[str, str]


@with_config(STRICT_CONFIG)
class _Proppatch001Op(TypedDict, total=False):
    expected_dead_props: dict[str, str]
    expected_props: list[str]
    failed_props: list[str]
    kind: Literal["atomic_failure", "success_state"]
    sibling_props: list[str]


@with_config(STRICT_CONFIG)
class _Proppatch001Resp(TypedDict, total=False):
    prop_statuses: dict[str, int]
    status: int


@with_config(STRICT_CONFIG)
class _Proppatch002Before(TypedDict, total=False):
    etag: str


@with_config(STRICT_CONFIG)
class _Proppatch002Op(TypedDict, total=False):
    expected_xml: str
    kind: Literal["collection_sync_delta", "infoset_roundtrip", "member_etag_sync"]
    member_href: str


@with_config(STRICT_CONFIG)
class _Proppatch002Resp(TypedDict, total=False):
    actual_xml: str
    status: int


@with_config(STRICT_CONFIG)
class _Proppatch002After(TypedDict, total=False):
    etag: str
    sync_reported_hrefs: list[str]
    sync_status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "proppatch_atomicity_and_ordering": schema(
        before=_ProppatchDeadPropsState,
        operation=_Proppatch001Op,
        response=_Proppatch001Resp,
        after=_ProppatchDeadPropsState,
    ),
    "proppatch_persistence_and_etag_sync": schema(
        before=_Proppatch002Before,
        operation=_Proppatch002Op,
        response=_Proppatch002Resp,
        after=_Proppatch002After,
    ),
}
