"""Strict observation payload schemas for RFC 7616 HTTP Digest invariants (`I-DIGEST-001` .. `I-DIGEST-006`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Digest001Op(TypedDict, total=False):
    kind: Literal["challenge_syntax_and_order", "stale_flag_semantics"]
    scenario: Literal[
        "expired_nonce_valid_creds",
        "replayed_nc",
        "unknown_user",
        "wrong_password",
    ]


@with_config(STRICT_CONFIG)
class _Digest001Resp(TypedDict, total=False):
    status: int
    www_authenticate: list[str]


@with_config(STRICT_CONFIG)
class _Digest002Op(TypedDict, total=False):
    kind: Literal["digest_auth_roundtrip"]
    scenario: Literal[
        "missing_qop_or_nc_or_cnonce",
        "preemptive_incrementing_nc",
        "replayed_nc",
        "valid_md5",
        "valid_sha256",
        "wrong_password",
    ]


@with_config(STRICT_CONFIG)
class _Digest002Resp(TypedDict, total=False):
    status: int


@with_config(STRICT_CONFIG)
class _Digest003Op(TypedDict, total=False):
    kind: Literal["duplicate_username_and_username_star", "uri_mismatch"]


@with_config(STRICT_CONFIG)
class _Digest003Resp(TypedDict, total=False):
    status: int
    www_authenticate: list[str]


@with_config(STRICT_CONFIG)
class _Digest004Op(TypedDict, total=False):
    kind: Literal["userhash_challenge_and_auth", "userhash_with_username_star_rejected"]


@with_config(STRICT_CONFIG)
class _Digest004Resp(TypedDict, total=False):
    challenge_status: int
    hashed_auth_status: int
    status: int
    www_authenticate: list[str]


@with_config(STRICT_CONFIG)
class _Digest005Op(TypedDict, total=False):
    algorithm: Literal["MD5", "SHA-256"]
    cnonce: str
    kind: Literal["authentication_info_header"]
    nc: str
    nonce: str
    password: str
    qop: Literal["auth"]
    realm: str
    uri: str
    username: str


@with_config(STRICT_CONFIG)
class _Digest005Resp(TypedDict, total=False):
    authentication_info: str | None
    status: int


@with_config(STRICT_CONFIG)
class _Digest006Op(TypedDict, total=False):
    kind: Literal["charset_challenge", "username_star_and_nfc_auth"]
    scenario: Literal[
        "nfd_password_matches_nfc",
        "nfd_username_matches_nfc",
        "username_star_utf8",
    ]


@with_config(STRICT_CONFIG)
class _Digest006Resp(TypedDict, total=False):
    status: int
    www_authenticate: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "digest_challenge_syntax_and_negotiation": schema(
        operation=_Digest001Op,
        response=_Digest001Resp,
    ),
    "digest_authorization_and_verification": schema(
        operation=_Digest002Op,
        response=_Digest002Resp,
    ),
    "digest_duplicate_username_and_uri_binding": schema(
        operation=_Digest003Op,
        response=_Digest003Resp,
    ),
    "digest_userhash_semantics": schema(
        operation=_Digest004Op,
        response=_Digest004Resp,
    ),
    "digest_authentication_info_semantics": schema(
        operation=_Digest005Op,
        response=_Digest005Resp,
    ),
    "digest_i18n_and_username_star": schema(
        operation=_Digest006Op,
        response=_Digest006Resp,
    ),
}
