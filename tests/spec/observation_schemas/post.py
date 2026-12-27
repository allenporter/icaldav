"""Strict observation payload schemas for POST add-member invariants (`I-POST-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Post001Op(TypedDict, total=False):
    collection_uri: str
    expected_body: str
    expects_sync_token: bool
    kind: Literal[
        "discover_add_member",
        "post_create_member",
        "post_locked_or_acl",
        "post_rejected_target",
    ]
    scenario: Literal["locked_no_token", "unauthenticated", "unauthorized"]
    target_kind: Literal["unmapped_collection", "unsupported_target"]


@with_config(STRICT_CONFIG)
class _Post001Resp(TypedDict, total=False):
    allow_header: str
    body: str
    etag: str
    in_allprop: bool
    location: str
    propfind_prop_href: str
    proppatch_error_xml: str
    proppatch_status: int
    status: int


@with_config(STRICT_CONFIG)
class _Post001After(TypedDict, total=False):
    get_body: str
    get_etag: str
    get_status: int
    member_count_after: int
    member_count_before: int
    sync_token_after: str
    sync_token_before: str


SCHEMAS: dict[str, CheckObservationSchema] = {
    "post_add_member_semantics": schema(
        operation=_Post001Op,
        response=_Post001Resp,
        after=_Post001After,
    ),
}
