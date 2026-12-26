"""Strict observation payload schemas for LOCK invariants (`I-LOCK-001` .. `I-LOCK-004`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


class _LockSpecPayload(TypedDict, total=False):
    root: str
    scope: str
    depth: str
    token: str
    creator: str


class _LockResourcePayload(TypedDict, total=False):
    exists: bool
    etag: str
    tokens: list[str]


@with_config(STRICT_CONFIG)
class _Lock001Op(TypedDict, total=False):
    expected_lock_count: int
    expected_owner_xml: str
    kind: Literal["lockdiscovery", "options", "proppatch_protected", "supportedlock"]


@with_config(STRICT_CONFIG)
class _Lock001Resp(TypedDict, total=False):
    allow_methods: list[str]
    dav_tokens: list[str]
    error_xml: str
    lockdiscovery_xml: str
    propstat_status: int
    status: int
    supportedlock_xml: str


@with_config(STRICT_CONFIG)
class _Lock002Before(TypedDict, total=False):
    existing_scopes: list[str]
    existing_tokens: list[str]
    in_scope_tokens: list[str]
    parent_exists: bool


@with_config(STRICT_CONFIG)
class _Lock002Op(TypedDict, total=False):
    depth: str
    expected_depth: str
    has_unlock_privilege: bool
    if_token: str
    is_creator: bool
    kind: Literal["lock_create", "lock_refresh", "lock_unmapped", "unlock"]
    lock_token_header: str
    owner_xml: str
    scope: str


@with_config(STRICT_CONFIG)
class _Lock002Resp(TypedDict, total=False):
    body_xml: str
    lock_token_header: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Lock002After(TypedDict, total=False):
    active_tokens: list[str]
    exists_after_unlock: bool


@with_config(STRICT_CONFIG)
class _Lock003Before(TypedDict, total=False):
    lock_creators: dict[str, str]
    lock_tokens: dict[str, str]
    locks: list[_LockSpecPayload]
    resources: dict[str, _LockResourcePayload]


@with_config(STRICT_CONFIG)
class _Lock003Op(TypedDict, total=False):
    affected_locked_resources: list[str]
    expect_423_missing_token: bool
    expected_submitted_tokens: list[str]
    if_evaluates_true: bool
    if_header: str
    if_headers: list[str]
    kind: Literal["if_header_eval", "write_lock_enforcement"]
    method: str
    principal: str
    request_uri: str
    submitted_tokens: list[str]


@with_config(STRICT_CONFIG)
class _LockBodyXmlResp(TypedDict, total=False):
    body_xml: str
    status: int


@with_config(STRICT_CONFIG)
class _Lock004Before(TypedDict, total=False):
    collection_lock_depth: str
    collection_uri: str


@with_config(STRICT_CONFIG)
class _Lock004Op(TypedDict, total=False):
    action: str
    collection_token_submitted: bool
    conflicting_descendant: str
    dest_directly_locked: bool
    dest_in_depth_infinity_lock: bool
    kind: Literal[
        "collection_depth_lock",
        "collection_lock_conflict",
        "delete_copy_move_lifecycle",
    ]
    locked_descendant: str
    method: str
    request_uri: str
    token_submitted: bool


@with_config(STRICT_CONFIG)
class _Lock004Resp(TypedDict, total=False):
    body_xml: str
    multistatus_entries: dict[str, int]
    status: int


@with_config(STRICT_CONFIG)
class _Lock004After(TypedDict, total=False):
    collection_locked: bool
    collection_still_exists: bool
    dest_has_source_lock: bool
    dest_indirectly_locked_by_dest_col: bool
    dest_indirectly_locked_by_source_col: bool
    dest_lock_preserved: bool
    lock_still_active: bool
    new_member_indirectly_locked: bool
    source_lock_still_active: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "lock_discovery_and_capabilities": schema(
        operation=_Lock001Op, response=_Lock001Resp
    ),
    "lock_lifecycle_and_compatibility": schema(
        before=_Lock002Before,
        operation=_Lock002Op,
        response=_Lock002Resp,
        after=_Lock002After,
    ),
    "lock_enforcement_and_if_header": schema(
        before=_Lock003Before, operation=_Lock003Op, response=_LockBodyXmlResp
    ),
    "lock_collection_depth_and_copymove_lifecycle": schema(
        before=_Lock004Before,
        operation=_Lock004Op,
        response=_Lock004Resp,
        after=_Lock004After,
    ),
}
