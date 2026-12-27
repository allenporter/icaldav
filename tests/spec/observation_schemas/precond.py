"""Strict observation payload schemas for PRECOND invariants (`I-PRECOND-001` .. `I-PRECOND-007`)."""

from __future__ import annotations

from typing import Annotated, TypedDict

from pydantic import AfterValidator, with_config

from .common import (
    STRICT_CONFIG,
    BodyStatusPayload,
    CheckObservationSchema,
    StatusOnlyResp,
    schema,
)


def _check_precond_resource_pair(
    value: list[str | bytes | None],
) -> list[str | bytes | None]:
    if (
        len(value) != 2
        or (value[0] is not None and not isinstance(value[0], str))
        or not isinstance(value[1], (str, bytes))
    ):
        raise ValueError("Expected 2-element [etag: str | None, body: str | bytes]")
    return value


_PrecondResourceValue = (
    tuple[str | None, str | bytes]
    | Annotated[list[str | bytes | None], AfterValidator(_check_precond_resource_pair)]
)


@with_config(STRICT_CONFIG)
class _Precond001Op(TypedDict, total=False):
    expected_body: str | bytes


@with_config(STRICT_CONFIG)
class _Precond001Resp(TypedDict, total=False):
    get_body: str | bytes
    get_content_type: str
    get_etag: str | None
    head_body_len: int
    head_content_type: str
    head_etag: str | None
    propfind_getetag: str | None


@with_config(STRICT_CONFIG)
class _Precond002Before(TypedDict, total=False):
    body: str | bytes | None
    etag: str


@with_config(STRICT_CONFIG)
class _Precond002Op(TypedDict, total=False):
    in_place: bool


@with_config(STRICT_CONFIG)
class _Precond002After(TypedDict, total=False):
    body: str | bytes | None
    etag: str | None


@with_config(STRICT_CONFIG)
class _Precond003Op(TypedDict, total=False):
    request_body: str | bytes


@with_config(STRICT_CONFIG)
class _Precond003Resp(TypedDict, total=False):
    put_etag: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Precond003After(TypedDict, total=False):
    body: str | bytes
    etag: str


@with_config(STRICT_CONFIG)
class _Precond004State(TypedDict, total=False):
    body: str | bytes | None
    etag: str | None
    exists: bool
    sync_token: str


@with_config(STRICT_CONFIG)
class _Precond004Op(TypedDict, total=False):
    header: str
    method: str


@with_config(STRICT_CONFIG)
class _Precond005State(TypedDict, total=False):
    resources: dict[str, _PrecondResourceValue]
    sync_token: str


@with_config(STRICT_CONFIG)
class _Precond005Op(TypedDict, total=False):
    expected_error_tag: str


@with_config(STRICT_CONFIG)
class _Precond006State(TypedDict, total=False):
    body: str | bytes | None
    etag: str | None
    exists: bool
    last_modified: str | None
    sync_token: str


@with_config(STRICT_CONFIG)
class _Precond006Op(TypedDict, total=False):
    if_match: str | None
    if_modified_since: str | None
    if_none_match: str | None
    if_unmodified_since: str | None
    method: str


@with_config(STRICT_CONFIG)
class _Precond006Resp(TypedDict, total=False):
    body_len: int
    cache_control: str | None
    etag: str | None
    last_modified: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Precond007State(TypedDict, total=False):
    body: str | bytes | None
    last_modified: str | None


@with_config(STRICT_CONFIG)
class _Precond007Op(TypedDict, total=False):
    in_place: bool


SCHEMAS: dict[str, CheckObservationSchema] = {
    "precond_strong_etag_and_getetag_consistency": schema(
        operation=_Precond001Op, response=_Precond001Resp
    ),
    "precond_etag_not_reused_for_different_body": schema(
        before=_Precond002Before, operation=_Precond002Op, after=_Precond002After
    ),
    "precond_put_etag_octet_equality": schema(
        operation=_Precond003Op, response=_Precond003Resp, after=_Precond003After
    ),
    "precond_failed_condition_returns_412_and_preserves_state": schema(
        before=_Precond004State,
        operation=_Precond004Op,
        response=StatusOnlyResp,
        after=_Precond004State,
    ),
    "precond_caldav_domain_rejection_preserves_collection": schema(
        before=_Precond005State,
        operation=_Precond005Op,
        response=BodyStatusPayload,
        after=_Precond005State,
    ),
    "precond_conditional_date_evaluation": schema(
        before=_Precond006State,
        operation=_Precond006Op,
        response=_Precond006Resp,
        after=_Precond006State,
    ),
    "precond_last_modified_validator_lifecycle": schema(
        before=_Precond007State,
        operation=_Precond007Op,
        after=_Precond007State,
    ),
}
