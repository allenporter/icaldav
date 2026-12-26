"""Strict observation payload schemas for SYNC invariants (`I-SYNC-001` .. `I-SYNC-010`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import (
    STRICT_CONFIG,
    BodyStatusPayload,
    CheckObservationSchema,
    StatusOnlyResp,
    schema,
)


class _SyncEntryPayload(TypedDict, total=False):
    href: str
    ok_props: dict[str, str]
    direct_statuses: list[int | str]
    duplicate_ok_props: list[str]
    forbidden_props: list[str]
    not_found_props: list[str]
    other_propstat_statuses: list[int]
    propstat_count: int
    propstat_statuses: list[str | None]


class _SyncPagePayload(TypedDict, total=False):
    status: int
    member_hrefs: list[str]
    has_collection_507: bool
    sync_token: str


class _SyncResourcePayload(TypedDict, total=False):
    exists: bool
    sync_token: str
    tokens: list[str]


class _SyncResourceRefPayload(TypedDict, total=False):
    href: str
    etag: str


class _SyncExpectedChangedPayload(TypedDict, total=False):
    href: str
    expected_200_props: dict[str, str]
    expected_403_props: list[str]
    expected_404_props: list[str]


class _SyncOutcomePayload(TypedDict, total=False):
    status: int
    condition: str
    sync_token: str
    resources: list[_SyncResourceRefPayload]


@with_config(STRICT_CONFIG)
class _Sync001Resp(TypedDict, total=False):
    propfind_sync_token: str
    report_sync_tokens: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Sync002Before(TypedDict, total=False):
    deleted_hrefs: list[str]
    live_hrefs: list[str]


@with_config(STRICT_CONFIG)
class _Sync002Resp(TypedDict, total=False):
    changed_hrefs: list[str]
    removed_hrefs: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Sync003Before(TypedDict, total=False):
    expected_changed: list[str]
    expected_removed: list[str]


@with_config(STRICT_CONFIG)
class _Sync003Resp(TypedDict, total=False):
    entries: list[_SyncEntryPayload]
    status: int


@with_config(STRICT_CONFIG)
class _Sync004Op(TypedDict, total=False):
    depth: str | None
    kind: Literal["invalid_token", "marshalling"]
    sync_level: str | None


@with_config(STRICT_CONFIG)
class _Sync005Before(TypedDict, total=False):
    collection_href: str
    expected_hrefs: list[str]


@with_config(STRICT_CONFIG)
class _Sync005Op(TypedDict, total=False):
    limit: int


@with_config(STRICT_CONFIG)
class _Sync005Resp(TypedDict, total=False):
    pages: list[_SyncPagePayload]
    top_level_error: BodyStatusPayload


@with_config(STRICT_CONFIG)
class _Sync006Before(TypedDict, total=False):
    resources: dict[str, _SyncResourcePayload]
    sync_token: str


@with_config(STRICT_CONFIG)
class _Sync006Op(TypedDict, total=False):
    expected_statuses: list[int]
    expected_submitted_tokens: list[str]
    if_header: str
    if_headers: list[str]
    request_uri: str


@with_config(STRICT_CONFIG)
class _Sync006After(TypedDict, total=False):
    sync_token: str


@with_config(STRICT_CONFIG)
class _SyncCacheState(TypedDict, total=False):
    cached_hrefs: list[str]
    sync_token: str | None


@with_config(STRICT_CONFIG)
class _Sync007Op(TypedDict, total=False):
    changed_hrefs: list[str]
    collection_path: str
    collection_url: str
    deleted_hrefs: list[str]
    fail_on_delete: bool
    kind: Literal["apply_sync", "parse_page"]
    new_sync_token: str
    response_xml: str | bytes
    stored_token: str


@with_config(STRICT_CONFIG)
class _Sync007Resp(TypedDict, total=False):
    changed_hrefs: list[str]
    deleted_hrefs: list[str]


@with_config(STRICT_CONFIG)
class _Sync007After(TypedDict, total=False):
    cached_hrefs: list[str]
    raised: bool
    sync_token: str | None


@with_config(STRICT_CONFIG)
class _Sync008Op(TypedDict, total=False):
    collection_url: str
    initial_token: str
    kind: Literal["auto_paginate", "detect_507"]
    pages_xml: list[str | bytes]
    response_xml: str | bytes


@with_config(STRICT_CONFIG)
class _Sync008Resp(TypedDict, total=False):
    changed: list[_SyncResourceRefPayload]
    deleted_hrefs: list[str]
    has_more: bool
    raised: bool
    sent_tokens: list[str]
    sync_token: str | None


@with_config(STRICT_CONFIG)
class _Sync009Op(TypedDict, total=False):
    expected_changed: list[_SyncExpectedChangedPayload]
    expected_removed: list[str]


@with_config(STRICT_CONFIG)
class _Sync009Resp(TypedDict, total=False):
    entries: list[_SyncEntryPayload]
    status: int
    sync_token: str


@with_config(STRICT_CONFIG)
class _Sync010Before(TypedDict, total=False):
    cached_etags: dict[str, str]
    stored_token: str


@with_config(STRICT_CONFIG)
class _Sync010Op(TypedDict, total=False):
    outcomes: list[_SyncOutcomePayload]


@with_config(STRICT_CONFIG)
class _Sync010Resp(TypedDict, total=False):
    fallback_propfind: bool
    fetched_hrefs: list[str]
    path_used: str
    raised: bool
    sent_sync_tokens: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "sync_token_uri_and_property_consistency": schema(response=_Sync001Resp),
    "sync_initial_complete_unique_no_tombstones": schema(
        before=_Sync002Before, response=_Sync002Resp
    ),
    "sync_incremental_delta_wire_shape_and_collapse": schema(
        before=_Sync003Before, response=_Sync003Resp
    ),
    "sync_token_validity_and_marshalling": schema(
        operation=_Sync004Op, response=BodyStatusPayload
    ),
    "sync_limit_truncation_and_convergence": schema(
        before=_Sync005Before, operation=_Sync005Op, response=_Sync005Resp
    ),
    "sync_token_in_if_header": schema(
        before=_Sync006Before,
        operation=_Sync006Op,
        response=StatusOnlyResp,
        after=_Sync006After,
    ),
    "sync_client_tombstone_handling": schema(
        before=_SyncCacheState,
        operation=_Sync007Op,
        response=_Sync007Resp,
        after=_Sync007After,
    ),
    "sync_client_truncation_handling": schema(
        operation=_Sync008Op, response=_Sync008Resp
    ),
    "sync_collection_requested_props": schema(
        operation=_Sync009Op, response=_Sync009Resp
    ),
    "sync_client_valid_token_retry": schema(
        before=_Sync010Before,
        operation=_Sync010Op,
        response=_Sync010Resp,
        after=_SyncCacheState,
    ),
}
