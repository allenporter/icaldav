"""Strict observation payload schemas for HTTP auth invariants (`I-AUTH-001`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _AuthDigestAndBasicTlsOp(TypedDict, total=False):
    expect_stale: bool
    expected_status: int
    kind: Literal[
        "digest_challenge",
        "digest_authenticated",
        "digest_rejected",
        "basic_insecure_blocked",
    ]


@with_config(STRICT_CONFIG)
class _AuthDigestAndBasicTlsResp(TypedDict, total=False):
    cache_control: str | None
    status: int
    www_authenticate: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "auth_digest_and_basic_tls": schema(
        operation=_AuthDigestAndBasicTlsOp,
        response=_AuthDigestAndBasicTlsResp,
    ),
}
