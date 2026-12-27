"""Strict observation payload schemas for `/principals/` PROPFIND enumeration (`I-PROPFIND-005`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _PrincipalPropPayload(TypedDict, total=False):
    tag: str
    text: str | None
    child_tags: list[str]
    hrefs: list[str]


@with_config(STRICT_CONFIG)
class _PrincipalPropstatPayload(TypedDict, total=False):
    status: int
    props: list[_PrincipalPropPayload]


@with_config(STRICT_CONFIG)
class _PrincipalEntryPayload(TypedDict, total=False):
    href: str
    propstats: list[_PrincipalPropstatPayload]


@with_config(STRICT_CONFIG)
class _MemberCheckPayload(TypedDict, total=False):
    href: str
    require_principal_resourcetype: bool
    require_collection_resourcetype: bool
    forbid_principal_resourcetype: bool
    expected_displayname: str
    expected_href_props: dict[str, list[str]]
    expected_text_props: dict[str, str]


@with_config(STRICT_CONFIG)
class _PrincipalsEnumOp(TypedDict, total=False):
    expected_href: str
    expected_hrefs: list[str]
    expected_status: Literal[401, 403]
    forbidden_tokens: list[str]
    kind: Literal["principals_depth1", "principals_depth0", "principals_access_denied"]
    member_checks: list[_MemberCheckPayload]


@with_config(STRICT_CONFIG)
class _PrincipalsEnumResp(TypedDict, total=False):
    body: str
    content_type: str
    entries: list[_PrincipalEntryPayload]
    status: int
    www_authenticate: str


SCHEMAS: dict[str, CheckObservationSchema] = {
    "propfind_principals_enumeration": schema(
        operation=_PrincipalsEnumOp, response=_PrincipalsEnumResp
    ),
}
