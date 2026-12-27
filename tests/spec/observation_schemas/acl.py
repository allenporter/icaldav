"""Strict observation payload schemas for ACL invariants (`I-ACL-001` .. `I-ACL-024`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import (
    STRICT_CONFIG,
    AclAcePayload,
    BodyStatusPayload,
    CheckObservationSchema,
    MatchedReportsResp,
    schema,
)


class _ImmutableAcePayload(AclAcePayload, total=False):
    protected: bool
    inherited: bool


class _AclEntryPayload(TypedDict, total=False):
    href: str
    ok_props: dict[str, str]
    direct_statuses: list[int | str]
    forbidden_props: list[str]
    missing_props: list[str]
    has_propstats: bool


class _AclReturnedEntryPayload(TypedDict, total=False):
    href: str
    ok_props: dict[str, str]


class _AclExpectedPropsPayload(TypedDict, total=False):
    ok_props: dict[str, str]
    forbidden_props: list[str]
    missing_props: list[str]


class _AclPrincipalGroupPayload(TypedDict, total=False):
    direct_groups: list[str]
    direct_members: list[str]


@with_config(STRICT_CONFIG)
class _Acl001Op(TypedDict, total=False):
    kind: Literal["current_user_privileges", "privilege_tree"]


@with_config(STRICT_CONFIG)
class _Acl001Resp(TypedDict, total=False):
    current_user_privilege_set_xml: str
    supported_privilege_set_xml: str


@with_config(STRICT_CONFIG)
class _Acl002Op(TypedDict, total=False):
    kind: Literal["allprop", "explicit_props", "options"]


@with_config(STRICT_CONFIG)
class _Acl002Resp(TypedDict, total=False):
    dav_tokens: list[str]
    prop_statuses: dict[str, int]
    prop_xml: dict[str, str]
    returned_props: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Acl003State(TypedDict, total=False):
    acl_aces: list[AclAcePayload]
    immutable_aces: list[_ImmutableAcePayload]


@with_config(STRICT_CONFIG)
class _Acl003Op(TypedDict, total=False):
    expected_error: str
    kind: Literal["precondition_failure", "replace_aces", "syntax_error"]
    requested_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl004Before(TypedDict, total=False):
    source_acl_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl004Op(TypedDict, total=False):
    allowed_statuses: list[int]
    authenticated: bool
    expected_allowed: bool
    kind: Literal["copy_move_acl", "method_access"]
    method: str
    required_privilege: str
    target_href: str


@with_config(STRICT_CONFIG)
class _Acl004After(TypedDict, total=False):
    default_acl_aces: list[AclAcePayload]
    dest_acl_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl005State(TypedDict, total=False):
    principal_url: str


@with_config(STRICT_CONFIG)
class _Acl005Op(TypedDict, total=False):
    expected_href: str
    is_principal: bool
    kind: Literal[
        "allprop", "explicit_propfind", "proppatch_protected", "unmapped_principal"
    ]


@with_config(STRICT_CONFIG)
class _Acl005Resp(TypedDict, total=False):
    principal_url_xml: str
    prop_status: int | None
    returned_props: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Acl006Op(TypedDict, total=False):
    expected_alternate_uris: list[str]
    expected_direct_groups: list[str]
    expected_direct_members: list[str]
    is_group: bool
    kind: Literal["allprop", "direct_bidirectionality", "explicit_principal_props"]
    member_principal_urls: dict[str, str]


@with_config(STRICT_CONFIG)
class _Acl006Resp(TypedDict, total=False):
    principals: dict[str, _AclPrincipalGroupPayload]
    prop_statuses: dict[str, int]
    prop_xml: dict[str, str]
    returned_props: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Acl007Op(TypedDict, total=False):
    allowed_statuses: list[int]
    authenticated: bool
    expected_allowed: bool
    expected_excluded: list[str]
    expected_included: list[str]
    kind: Literal["group_access", "group_cups"]
    required_privilege: str
    target_href: str


@with_config(STRICT_CONFIG)
class _Acl007Resp(TypedDict, total=False):
    body: str | bytes
    cups_xml: str
    prop_status: int
    status: int


@with_config(STRICT_CONFIG)
class _Acl008Op(TypedDict, total=False):
    depth: str | None
    expected_match: str
    expected_prop_tag: str
    method: str
    request_body: str | bytes


@with_config(STRICT_CONFIG)
class _Acl008Resp(TypedDict, total=False):
    error_kind: str | None
    returned_entries: list[_AclReturnedEntryPayload]
    server_response_xml: str | bytes
    server_status: int


@with_config(STRICT_CONFIG)
class _Acl009Op(TypedDict, total=False):
    excluded_pseudo_principals: list[str]
    expected_href_principals: list[str]
    expected_present: bool
    expected_property_principals: list[str]
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal["invalid_request", "prop_set_query", "supported_report_set"]


@with_config(STRICT_CONFIG)
class _AclEntriesResp(TypedDict, total=False):
    entries: list[_AclEntryPayload]
    status: int
    supported_reports: list[str]


@with_config(STRICT_CONFIG)
class _Acl010Op(TypedDict, total=False):
    expected_hrefs: list[str]
    expected_present: bool
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal["invalid_request", "match_query", "supported_report_set"]
    prop_requested: bool


@with_config(STRICT_CONFIG)
class _Acl011Op(TypedDict, total=False):
    expected_hrefs: list[str]
    expected_present: bool
    expected_properties: list[str]
    kind: Literal[
        "search_property_set", "searchable_consistency", "supported_report_set"
    ]
    property: str


@with_config(STRICT_CONFIG)
class _Acl012Op(TypedDict, total=False):
    exact_case_hrefs: list[str]
    expected_hrefs: list[str]
    expected_present: bool
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal[
        "invalid_request", "limit_exceeded", "search_query", "supported_report_set"
    ]
    prop_requested: bool


@with_config(STRICT_CONFIG)
class _Acl012Resp(TypedDict, total=False):
    body: str | bytes
    entries: list[_AclEntryPayload]
    status: int
    supported_reports: list[str]


@with_config(STRICT_CONFIG)
class _Acl013Op(TypedDict, total=False):
    kind: Literal["deny_ace", "invert_ace"]
    requested_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl014State(TypedDict, total=False):
    hrefs: list[str]


@with_config(STRICT_CONFIG)
class _Acl014Op(TypedDict, total=False):
    kind: Literal[
        "non_principal_props", "proppatch_group_member_set", "proppatch_protected"
    ]
    property: str
    requested_hrefs: list[str]


@with_config(STRICT_CONFIG)
class _Acl014Resp(TypedDict, total=False):
    prop_status: int | None
    prop_statuses: dict[str, int]
    status: int


@with_config(STRICT_CONFIG)
class _Acl015Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_referenced_principal", "denied_target"]
    principal_href: str
    requires_privilege: str


@with_config(STRICT_CONFIG)
class _Acl015Resp(TypedDict, total=False):
    body: str | bytes
    entries: list[_AclEntryPayload]
    status: int


@with_config(STRICT_CONFIG)
class _Acl016Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_target", "unsupported_target"]


@with_config(STRICT_CONFIG)
class _Acl017Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_target", "invalid_request"]


@with_config(STRICT_CONFIG)
class _Acl018Op(TypedDict, total=False):
    authenticated: bool
    expected_denied_href: str
    kind: Literal["denied_target", "missing_target", "unsupported_target"]


@with_config(STRICT_CONFIG)
class _Acl019Op(TypedDict, total=False):
    expected_allowed: bool
    expected_busy_count: int
    kind: Literal["free_busy_query_access"]
    target_is_collection: bool


@with_config(STRICT_CONFIG)
class _Acl019Resp(TypedDict, total=False):
    freebusy_prop_count: int
    has_vfreebusy: bool
    status: int


@with_config(STRICT_CONFIG)
class _Acl020Op(TypedDict, total=False):
    expected_displayname: str
    expected_href: str
    kind: Literal["principal_props", "search_parity"]


@with_config(STRICT_CONFIG)
class _Acl020Resp(TypedDict, total=False):
    displayname: str
    displayname_status: int | None
    matched_hrefs: list[str]
    resourcetype_status: int | None
    resourcetype_xml: str
    status: int


@with_config(STRICT_CONFIG)
class _Acl021Op(TypedDict, total=False):
    authenticated: bool
    expected_allowed: bool
    kind: Literal["options_access"]
    required_privilege: str
    target_href: str


@with_config(STRICT_CONFIG)
class _Acl021Resp(TypedDict, total=False):
    body: str | bytes
    dav_tokens: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Acl022Op(TypedDict, total=False):
    authenticated: bool
    authorized: bool
    kind: Literal["mapped_resource", "null_resource"]


@with_config(STRICT_CONFIG)
class _Acl022Resp(TypedDict, total=False):
    prop_statuses: dict[str, int]
    returned_props: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Acl023After(TypedDict, total=False):
    acl_aces: list[AclAcePayload]
    immutable_aces: list[_ImmutableAcePayload]
    protected_before_mutable: bool


@with_config(STRICT_CONFIG)
class _Acl023Op(TypedDict, total=False):
    kind: Literal["conflict_rejected", "non_conflicting_accepted", "preserve_protected"]
    requested_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl024Op(TypedDict, total=False):
    kind: Literal["foreign_extension_ignored", "unknown_dav_rejected"]
    requested_aces: list[AclAcePayload]


@with_config(STRICT_CONFIG)
class _Acl025Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["read_free_busy_non_implication", "read_free_busy_supported_target"]
    method: str
    required_privilege: str
    target_href: str


@with_config(STRICT_CONFIG)
class _Acl025Resp(TypedDict, total=False):
    body: str | bytes
    grant_persisted: bool
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "acl_privilege_tree_and_current_user_set": schema(
        operation=_Acl001Op, response=_Acl001Resp
    ),
    "acl_live_properties_and_discovery": schema(
        operation=_Acl002Op, response=_Acl002Resp
    ),
    "acl_method_replace_and_preconditions": schema(
        before=_Acl003State,
        operation=_Acl003Op,
        response=BodyStatusPayload,
        after=_Acl003State,
    ),
    "acl_evaluation_and_enforcement": schema(
        before=_Acl004Before,
        operation=_Acl004Op,
        response=BodyStatusPayload,
        after=_Acl004After,
    ),
    "acl_principal_url_property": schema(
        before=_Acl005State,
        operation=_Acl005Op,
        response=_Acl005Resp,
        after=_Acl005State,
    ),
    "acl_principal_group_properties_read": schema(
        operation=_Acl006Op, response=_Acl006Resp
    ),
    "acl_group_membership_evaluation": schema(
        operation=_Acl007Op, response=_Acl007Resp
    ),
    "acl_client_principal_property_search": schema(
        operation=_Acl008Op, response=_Acl008Resp
    ),
    "acl_principal_prop_set_query": schema(
        operation=_Acl009Op, response=_AclEntriesResp
    ),
    "principal_match_query": schema(operation=_Acl010Op, response=_AclEntriesResp),
    "principal_search_property_set_query": schema(
        operation=_Acl011Op, response=MatchedReportsResp
    ),
    "principal_property_search_query": schema(
        operation=_Acl012Op, response=_Acl012Resp
    ),
    "acl_method_deny_and_invert_policies": schema(
        before=_Acl003State,
        operation=_Acl013Op,
        response=BodyStatusPayload,
        after=_Acl003State,
    ),
    "acl_principal_group_properties_write": schema(
        before=_Acl014State,
        operation=_Acl014Op,
        response=_Acl014Resp,
        after=_Acl014State,
    ),
    "acl_principal_prop_set_access": schema(operation=_Acl015Op, response=_Acl015Resp),
    "principal_match_targets_and_access": schema(
        operation=_Acl016Op, response=BodyStatusPayload
    ),
    "principal_search_property_set_errors": schema(
        operation=_Acl017Op, response=BodyStatusPayload
    ),
    "principal_property_search_targets_and_access": schema(
        operation=_Acl018Op, response=BodyStatusPayload
    ),
    "acl_free_busy_query_access": schema(operation=_Acl019Op, response=_Acl019Resp),
    "acl_principal_core_properties": schema(operation=_Acl020Op, response=_Acl020Resp),
    "acl_options_read_enforcement": schema(operation=_Acl021Op, response=_Acl021Resp),
    "acl_null_resource_exclusion": schema(operation=_Acl022Op, response=_Acl022Resp),
    "acl_protected_ace_conflict": schema(
        before=_Acl003State,
        operation=_Acl023Op,
        response=BodyStatusPayload,
        after=_Acl023After,
    ),
    "acl_xml_ignore_extensions": schema(
        before=_Acl003State,
        operation=_Acl024Op,
        response=BodyStatusPayload,
        after=_Acl003State,
    ),
    "caldav_acl_method_adherence": schema(operation=_Acl025Op, response=_Acl025Resp),
}
