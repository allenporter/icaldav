"""Strict observation payload schemas for DISCOVERY invariants (`I-DISCOVERY-001` .. `I-DISCOVERY-006`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Discovery001Op(TypedDict, total=False):
    authenticated: bool
    expected_target: str
    kind: Literal["client_redirect", "well_known_request"]
    method: str
    redirect_status: int


@with_config(STRICT_CONFIG)
class _Discovery001Resp(TypedDict, total=False):
    followed_target: str
    location: str | None
    status: int
    succeeded: bool
    www_authenticate: str | None


@with_config(STRICT_CONFIG)
class _Discovery002Op(TypedDict, total=False):
    kind: Literal[
        "authenticated_propfind", "proppatch_protected", "unauthenticated_propfind"
    ]


@with_config(STRICT_CONFIG)
class _Discovery002Resp(TypedDict, total=False):
    child_tags: list[str]
    href: str
    prop_status: int
    status: int


@with_config(STRICT_CONFIG)
class _DiscoveryPrincipalUrlsAfter(TypedDict, total=False):
    principal_urls: list[str]


@with_config(STRICT_CONFIG)
class _Discovery003Op(TypedDict, total=False):
    expect_calendar: bool
    kind: Literal["allprop_home_set", "calendar_resourcetype", "principal_home_set"]


@with_config(STRICT_CONFIG)
class _Discovery003Resp(TypedDict, total=False):
    child_tags: list[str]
    hrefs: list[str]
    prop_status: int
    resourcetype: list[str]
    returned_prop_tags: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Discovery004Op(TypedDict, total=False):
    kind: Literal["nested_calendar_forbidden", "resourcetype"]
    resource_kind: str


@with_config(STRICT_CONFIG)
class _Discovery004Resp(TypedDict, total=False):
    prop_status: int
    resourcetype: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _ExistsAfter(TypedDict, total=False):
    exists: bool


@with_config(STRICT_CONFIG)
class _Discovery005Op(TypedDict, total=False):
    acl_allows_read: bool
    auth_state: str
    kind: Literal["propfind_with_auth"]
    propname: bool
    requests_current_user_principal: bool
    target_kind: str


@with_config(STRICT_CONFIG)
class _Discovery005Resp(TypedDict, total=False):
    child_tags: list[str]
    cup_child_tags: list[str]
    cup_text: str
    href: str
    location: str | None
    prop_status: int
    returned_prop_tags: list[str]
    status: int
    www_authenticate: str | None


@with_config(STRICT_CONFIG)
class _Discovery006Op(TypedDict, total=False):
    expected_auth_headers: list[str | None]
    expected_depths: list[str]
    expected_methods: list[str]
    expected_result: str | list[str]
    expected_target: str
    failure_reason: str
    initial_status: int
    kind: Literal[
        "follow_discovery_redirects",
        "reject_unsafe_or_invalid_redirect",
        "well_known_fallback",
    ]
    redirect_statuses: list[int]
    redirected_before_error: bool


@with_config(STRICT_CONFIG)
class _Discovery006Resp(TypedDict, total=False):
    auth_sent_on_downgrade_or_cross_origin: bool
    error_kind: str | None
    error_raised: bool
    followed_target: str
    observed_auth_headers: list[str | None]
    observed_depths: list[str | None]
    observed_methods: list[str]
    probed_paths: list[str]
    rejected: bool
    result: str | list[str]
    succeeded: bool


@with_config(STRICT_CONFIG)
class _Discovery007Op(TypedDict, total=False):
    kind: Literal["options_calendar_access"]


@with_config(STRICT_CONFIG)
class _Discovery007Resp(TypedDict, total=False):
    dav_tokens: list[str]
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "well_known_caldav_redirect": schema(
        operation=_Discovery001Op, response=_Discovery001Resp
    ),
    "current_user_principal_semantics": schema(
        operation=_Discovery002Op,
        response=_Discovery002Resp,
        after=_DiscoveryPrincipalUrlsAfter,
    ),
    "calendar_home_set_and_resourcetype": schema(
        operation=_Discovery003Op, response=_Discovery003Resp
    ),
    "calendar_collection_semantics": schema(
        operation=_Discovery004Op, response=_Discovery004Resp, after=_ExistsAfter
    ),
    "current_user_principal_auth_enforcement": schema(
        operation=_Discovery005Op,
        response=_Discovery005Resp,
        after=_DiscoveryPrincipalUrlsAfter,
    ),
    "client_discovery_redirect_semantics": schema(
        operation=_Discovery006Op, response=_Discovery006Resp
    ),
    "options_calendar_access_advertisement": schema(
        operation=_Discovery007Op, response=_Discovery007Resp
    ),
}
