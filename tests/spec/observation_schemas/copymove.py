"""Strict observation payload schemas for COPY/MOVE invariants (`I-COPYMOVE-001` .. `I-COPYMOVE-005`)."""

from __future__ import annotations

from typing import TypedDict

from pydantic import with_config

from .common import (
    STRICT_CONFIG,
    AclAcePayload,
    BodyStatusPayload,
    CheckObservationSchema,
    StatusOnlyResp,
    schema,
)


class _CopymoveAcePayload(AclAcePayload, total=False):
    grant: list[str]


@with_config(STRICT_CONFIG)
class _Copymove001Before(TypedDict, total=False):
    dest_body: str | bytes
    src_body: str | bytes


@with_config(STRICT_CONFIG)
class _Copymove001Op(TypedDict, total=False):
    expected_status: int
    expected_statuses: list[int]
    must_not_create_parent: bool
    preserve_dest: bool
    preserve_src: bool


@with_config(STRICT_CONFIG)
class _Copymove001After(TypedDict, total=False):
    dest_body: str | bytes
    parent_exists: bool
    src_body: str | bytes


@with_config(STRICT_CONFIG)
class _Copymove002Before(TypedDict, total=False):
    dest_body: str | bytes
    dest_etag: str
    src_body: str | bytes
    src_dead_props: dict[str, str]


@with_config(STRICT_CONFIG)
class _Copymove002Op(TypedDict, total=False):
    dest_href: str
    method: str
    overwrote: bool
    src_href: str


@with_config(STRICT_CONFIG)
class _Copymove002After(TypedDict, total=False):
    dest_body: str | bytes | None
    dest_dead_props: dict[str, str]
    dest_etag: str | None
    dest_exists: bool
    dest_sync_changed: list[str]
    dest_sync_removed: list[str]
    src_body: str | bytes | None
    src_exists: bool
    src_sync_changed: list[str]
    src_sync_removed: list[str]


@with_config(STRICT_CONFIG)
class _Copymove003State(TypedDict, total=False):
    dest_members: dict[str, str | bytes]
    src_members: dict[str, str | bytes]


@with_config(STRICT_CONFIG)
class _Copymove003Op(TypedDict, total=False):
    method: str


class _CopymoveCollectionOpBase(TypedDict, total=False):
    descendant_error: bool
    error_href: str
    error_kind: str
    error_side: str
    expected_status: int
    expected_statuses: list[int]
    overwrote: bool
    rejected: bool


@with_config(STRICT_CONFIG)
class _CopymoveCollectionResp(TypedDict, total=False):
    cache_control: str
    error_statuses: dict[str, int]
    status: int


@with_config(STRICT_CONFIG)
class _Copymove004Before(TypedDict, total=False):
    dest_exists: bool
    dest_members: dict[str, str | bytes]
    src_dead_props: dict[str, str]
    src_exists: bool
    src_kind: str
    src_members: dict[str, str | bytes]


@with_config(STRICT_CONFIG)
class _Copymove004Op(_CopymoveCollectionOpBase, total=False):
    depth: str


@with_config(STRICT_CONFIG)
class _Copymove004After(TypedDict, total=False):
    dest_acl_copied: bool
    dest_dead_props: dict[str, str]
    dest_exists: bool
    dest_kind: str
    dest_locks_duplicated: bool
    dest_members: dict[str, str | bytes]
    src_exists: bool
    src_members: dict[str, str | bytes]


@with_config(STRICT_CONFIG)
class _Copymove005Before(TypedDict, total=False):
    dest_exists: bool
    dest_had_lock: bool
    dest_kind: str
    dest_members: dict[str, str | bytes]
    src_acl: list[_CopymoveAcePayload]
    src_dead_props: dict[str, str]
    src_exists: bool
    src_kind: str
    src_members: dict[str, str | bytes]


@with_config(STRICT_CONFIG)
class _Copymove005Op(_CopymoveCollectionOpBase, total=False):
    expected_sync_changed: list[str]
    expected_sync_removed: list[str]


@with_config(STRICT_CONFIG)
class _Copymove005After(TypedDict, total=False):
    dest_acl: list[_CopymoveAcePayload]
    dest_dead_props: dict[str, str]
    dest_exists: bool
    dest_kind: str
    dest_lock_active: bool
    dest_members: dict[str, str | bytes]
    dest_sync_changed: list[str]
    dest_sync_removed: list[str]
    src_exists: bool
    src_lock_moved: bool
    src_members: dict[str, str | bytes]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "copymove_destination_and_overwrite": schema(
        before=_Copymove001Before,
        operation=_Copymove001Op,
        response=StatusOnlyResp,
        after=_Copymove001After,
    ),
    "copymove_state_props_and_sync": schema(
        before=_Copymove002Before,
        operation=_Copymove002Op,
        after=_Copymove002After,
    ),
    "copymove_caldav_uid_precondition": schema(
        before=_Copymove003State,
        operation=_Copymove003Op,
        response=BodyStatusPayload,
        after=_Copymove003State,
    ),
    "collection_copy_semantics": schema(
        before=_Copymove004Before,
        operation=_Copymove004Op,
        response=_CopymoveCollectionResp,
        after=_Copymove004After,
    ),
    "collection_move_semantics": schema(
        before=_Copymove005Before,
        operation=_Copymove005Op,
        response=_CopymoveCollectionResp,
        after=_Copymove005After,
    ),
}
