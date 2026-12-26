"""Strict per-check observation payload schemas for `tests/spec/`.

Every registered predicate check maps to four Pydantic-validated `TypedDict`s
(`before`, `operation`, `response`, `after`) configured with `extra="forbid"` and
`strict=True`. Misspelled keys, cross-check keys, coerced types, and unexpected
explicit `None` values fail loudly at both invariant load time and evaluation
time while leaving predicate inputs as plain dicts.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated, Any, Literal, TypedDict

from pydantic import AfterValidator, ConfigDict, TypeAdapter, with_config

_STRICT = ConfigDict(extra="forbid", strict=True)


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


def _check_ics_property_triple(
    value: list[str | dict[str, list[str]]],
) -> list[str | dict[str, list[str]]]:
    if (
        len(value) != 3
        or not isinstance(value[0], str)
        or not isinstance(value[1], dict)
        or not isinstance(value[2], str)
    ):
        raise ValueError(
            "Expected 3-element [name: str, params: dict[str, list[str]], value: str]"
        )
    return value


def _check_freebusy_entry(
    value: list[str | list[str]],
) -> list[str | list[str]]:
    if (
        len(value) != 2
        or not isinstance(value[0], str)
        or not isinstance(value[1], list)
    ):
        raise ValueError("Expected 2-element [fbtype: str, periods: list[str]]")
    return value


_PrecondResourceValue = (
    tuple[str | None, str | bytes]
    | Annotated[list[str | bytes | None], AfterValidator(_check_precond_resource_pair)]
)
_IcsPropertyTriple = Annotated[
    list[str | dict[str, list[str]]], AfterValidator(_check_ics_property_triple)
]
_FreebusyEntry = Annotated[list[str | list[str]], AfterValidator(_check_freebusy_entry)]


@with_config(_STRICT)
class _EmptyPayload(TypedDict):
    pass


# --- Shared nested shapes ---


class _AclAcePayload(TypedDict, total=False):
    principal: str
    invert: bool
    action: str
    privileges: list[str]


class _ImmutableAcePayload(_AclAcePayload, total=False):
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


_CalpropDataEntry = TypedDict(
    "_CalpropDataEntry", {"content-type": str, "version": str}, total=False
)


class _CopymoveAcePayload(_AclAcePayload, total=False):
    grant: list[str]


class _FreebusyIntervalPayload(TypedDict, total=False):
    start: str
    end: str
    fbtype: str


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


class _PropEntryPayload(TypedDict, total=False):
    tag: str
    text: str | None
    child_tags: list[str]


class _PropstatEntryPayload(TypedDict, total=False):
    status: int
    props: list[_PropEntryPayload]


class _QueryEntryPayload(TypedDict, total=False):
    href: str
    ok_props: dict[str, str]
    direct_statuses: list[int | str]
    duplicate_ok_props: list[str]
    non_200_propstat_count: int
    not_found_props: list[str]
    other_propstat_statuses: list[int]
    propstat_count: int


class _QueryExpandedResponsePayload(TypedDict, total=False):
    href: str
    status: int
    ok_props: list[str]


class _QueryComponentPayload(TypedDict, total=False):
    comp: str
    dtstart: str | None
    forbidden_props: list[str]
    has_range_param: bool
    has_tzid_param: bool
    has_value_date_param: bool
    recurrence_id: str | None
    summary: str
    temporal_values: list[str]


class _QueryExpectedInstancePayload(TypedDict, total=False):
    comp: str
    dtstart: str | None
    is_initial: bool
    is_recurring: bool
    recurrence_id: str | None
    summary: str


class _QueryOverridePayload(TypedDict, total=False):
    comp: str
    range: list[str]
    recurrence_id: str
    summary: str


class _IcsTreeNode(TypedDict):
    name: str
    properties: list[_IcsPropertyTriple]
    components: list[_IcsTreeNode]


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


class _BodyStatusResp(TypedDict, total=False):
    body: str | bytes
    status: int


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


# --- ACL (I-ACL-001 .. I-ACL-019) ---


@with_config(_STRICT)
class _Acl001Op(TypedDict, total=False):
    kind: Literal["current_user_privileges", "privilege_tree"]


@with_config(_STRICT)
class _Acl001Resp(TypedDict, total=False):
    current_user_privilege_set_xml: str
    supported_privilege_set_xml: str


@with_config(_STRICT)
class _Acl002Op(TypedDict, total=False):
    kind: Literal["allprop", "explicit_props", "options"]


@with_config(_STRICT)
class _Acl002Resp(TypedDict, total=False):
    dav_tokens: list[str]
    prop_statuses: dict[str, int]
    prop_xml: dict[str, str]
    returned_props: list[str]
    status: int


@with_config(_STRICT)
class _Acl003State(TypedDict, total=False):
    acl_aces: list[_AclAcePayload]
    immutable_aces: list[_ImmutableAcePayload]


@with_config(_STRICT)
class _Acl003Op(TypedDict, total=False):
    expected_error: str
    kind: Literal["precondition_failure", "replace_aces", "syntax_error"]
    requested_aces: list[_AclAcePayload]


@with_config(_STRICT)
class _BodyStatusPayload(_BodyStatusResp, total=False):
    pass


@with_config(_STRICT)
class _Acl004Before(TypedDict, total=False):
    source_acl_aces: list[_AclAcePayload]


@with_config(_STRICT)
class _Acl004Op(TypedDict, total=False):
    allowed_statuses: list[int]
    authenticated: bool
    expected_allowed: bool
    kind: Literal["copy_move_acl", "method_access"]
    method: str
    required_privilege: str
    target_href: str


@with_config(_STRICT)
class _Acl004After(TypedDict, total=False):
    default_acl_aces: list[_AclAcePayload]
    dest_acl_aces: list[_AclAcePayload]


@with_config(_STRICT)
class _Acl005State(TypedDict, total=False):
    principal_url: str


@with_config(_STRICT)
class _Acl005Op(TypedDict, total=False):
    expected_href: str
    is_principal: bool
    kind: Literal[
        "allprop", "explicit_propfind", "proppatch_protected", "unmapped_principal"
    ]


@with_config(_STRICT)
class _Acl005Resp(TypedDict, total=False):
    principal_url_xml: str
    prop_status: int | None
    returned_props: list[str]
    status: int


@with_config(_STRICT)
class _Acl006Op(TypedDict, total=False):
    expected_alternate_uris: list[str]
    expected_direct_groups: list[str]
    expected_direct_members: list[str]
    is_group: bool
    kind: Literal["allprop", "direct_bidirectionality", "explicit_principal_props"]
    member_principal_urls: dict[str, str]


@with_config(_STRICT)
class _Acl006Resp(TypedDict, total=False):
    principals: dict[str, _AclPrincipalGroupPayload]
    prop_statuses: dict[str, int]
    prop_xml: dict[str, str]
    returned_props: list[str]
    status: int


@with_config(_STRICT)
class _Acl007Op(TypedDict, total=False):
    allowed_statuses: list[int]
    authenticated: bool
    expected_allowed: bool
    expected_excluded: list[str]
    expected_included: list[str]
    kind: Literal["group_access", "group_cups"]
    required_privilege: str
    target_href: str


@with_config(_STRICT)
class _Acl007Resp(TypedDict, total=False):
    body: str | bytes
    cups_xml: str
    prop_status: int
    status: int


@with_config(_STRICT)
class _Acl008Op(TypedDict, total=False):
    depth: str | None
    expected_match: str
    expected_prop_tag: str
    method: str
    request_body: str | bytes


@with_config(_STRICT)
class _Acl008Resp(TypedDict, total=False):
    error_kind: str | None
    returned_entries: list[_AclReturnedEntryPayload]
    server_response_xml: str | bytes
    server_status: int


@with_config(_STRICT)
class _Acl009Op(TypedDict, total=False):
    excluded_pseudo_principals: list[str]
    expected_href_principals: list[str]
    expected_present: bool
    expected_property_principals: list[str]
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal["invalid_request", "prop_set_query", "supported_report_set"]


@with_config(_STRICT)
class _AclEntriesResp(TypedDict, total=False):
    entries: list[_AclEntryPayload]
    status: int
    supported_reports: list[str]


@with_config(_STRICT)
class _Acl010Op(TypedDict, total=False):
    expected_hrefs: list[str]
    expected_present: bool
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal["invalid_request", "match_query", "supported_report_set"]
    prop_requested: bool


@with_config(_STRICT)
class _Acl011Op(TypedDict, total=False):
    expected_hrefs: list[str]
    expected_present: bool
    expected_properties: list[str]
    kind: Literal[
        "search_property_set", "searchable_consistency", "supported_report_set"
    ]
    property: str


@with_config(_STRICT)
class _MatchedReportsResp(TypedDict, total=False):
    body: str | bytes
    matched_hrefs: list[str]
    status: int
    supported_reports: list[str]


@with_config(_STRICT)
class _Acl012Op(TypedDict, total=False):
    exact_case_hrefs: list[str]
    expected_hrefs: list[str]
    expected_present: bool
    expected_props_by_href: dict[str, _AclExpectedPropsPayload]
    kind: Literal[
        "invalid_request", "limit_exceeded", "search_query", "supported_report_set"
    ]
    prop_requested: bool


@with_config(_STRICT)
class _Acl012Resp(TypedDict, total=False):
    body: str | bytes
    entries: list[_AclEntryPayload]
    status: int
    supported_reports: list[str]


@with_config(_STRICT)
class _Acl013Op(TypedDict, total=False):
    kind: Literal["deny_ace", "invert_ace"]
    requested_aces: list[_AclAcePayload]


@with_config(_STRICT)
class _Acl014State(TypedDict, total=False):
    hrefs: list[str]


@with_config(_STRICT)
class _Acl014Op(TypedDict, total=False):
    kind: Literal[
        "non_principal_props", "proppatch_group_member_set", "proppatch_protected"
    ]
    property: str
    requested_hrefs: list[str]


@with_config(_STRICT)
class _Acl014Resp(TypedDict, total=False):
    prop_status: int | None
    prop_statuses: dict[str, int]
    status: int


@with_config(_STRICT)
class _Acl015Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_referenced_principal", "denied_target"]
    principal_href: str
    requires_privilege: str


@with_config(_STRICT)
class _Acl015Resp(TypedDict, total=False):
    body: str | bytes
    entries: list[_AclEntryPayload]
    status: int


@with_config(_STRICT)
class _Acl016Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_target", "unsupported_target"]


@with_config(_STRICT)
class _Acl017Op(TypedDict, total=False):
    authenticated: bool
    kind: Literal["denied_target", "invalid_request"]


@with_config(_STRICT)
class _Acl018Op(TypedDict, total=False):
    authenticated: bool
    expected_denied_href: str
    kind: Literal["denied_target", "missing_target", "unsupported_target"]


@with_config(_STRICT)
class _Acl019Op(TypedDict, total=False):
    expected_allowed: bool
    expected_busy_count: int
    kind: Literal["free_busy_query_access"]
    target_is_collection: bool


@with_config(_STRICT)
class _Acl019Resp(TypedDict, total=False):
    freebusy_prop_count: int
    has_vfreebusy: bool
    status: int


# --- CALPROP (I-CALPROP-001 .. I-CALPROP-005) ---


class _CalpropOpBase(TypedDict, total=False):
    bare_allprop: bool
    calprops: list[str]
    property_tag: str
    require_cannot_modify_error: bool


class _CalpropWritePrecondOp(_CalpropOpBase, total=False):
    expected_precondition: str
    is_calendar: bool
    method: str
    should_succeed: bool


class _CalpropRespBase(TypedDict, total=False):
    error_conditions: list[str]
    prop_status: int
    returned_200_tags: list[str]
    status: int


@with_config(_STRICT)
class _CalpropWriteAfter(TypedDict, total=False):
    dest_exists: bool
    src_exists: bool
    unchanged: bool


@with_config(_STRICT)
class _Calprop001Op(_CalpropOpBase, total=False):
    action: str
    expected_text: str
    expected_xml_lang: str
    kind: Literal[
        "allprop_exclusion",
        "description_proppatch",
        "description_roundtrip",
        "protected_property_rejection",
    ]
    removed: bool


@with_config(_STRICT)
class _Calprop001Resp(_CalpropRespBase, total=False):
    has_child_elements: bool
    text: str
    xml_lang: str | None


@with_config(_STRICT)
class _UnchangedAfter(TypedDict, total=False):
    unchanged: bool


@with_config(_STRICT)
class _Calprop002Op(_CalpropWritePrecondOp, total=False):
    expected_components: list[str]
    kind: Literal[
        "allprop_exclusion",
        "component_set_prop",
        "protected_property_rejection",
        "write_precondition",
    ]


@with_config(_STRICT)
class _Calprop002Resp(_CalpropRespBase, total=False):
    components: list[str]
    non_comp_children: list[str]


@with_config(_STRICT)
class _Calprop003Op(_CalpropWritePrecondOp, total=False):
    expected_entries: list[_CalpropDataEntry]
    kind: Literal[
        "allprop_exclusion",
        "protected_property_rejection",
        "supported_data_prop",
        "write_precondition",
    ]


@with_config(_STRICT)
class _Calprop003Resp(_CalpropRespBase, total=False):
    entries: list[_CalpropDataEntry]
    invalid_children: list[str]


@with_config(_STRICT)
class _Calprop004Op(_CalpropOpBase, total=False):
    expected_excluded_hrefs: list[str]
    expected_matched_hrefs: list[str]
    expected_tzid: str
    kind: Literal[
        "allprop_exclusion",
        "protected_property_rejection",
        "timezone_query_resolution",
        "timezone_write",
    ]
    valid: bool


@with_config(_STRICT)
class _Calprop004Resp(_CalpropRespBase, total=False):
    matched_hrefs: list[str]
    returned_tzid: str
    vtimezone_count: int


@with_config(_STRICT)
class _Calprop004After(TypedDict, total=False):
    persisted: bool
    unchanged: bool


@with_config(_STRICT)
class _Calprop005Op(_CalpropWritePrecondOp, total=False):
    expected_size: int
    kind: Literal[
        "allprop_exclusion",
        "max_resource_size_prop",
        "protected_property_rejection",
        "write_precondition",
    ]


@with_config(_STRICT)
class _Calprop005Resp(_CalpropRespBase, total=False):
    raw_value: str


# --- COPYMOVE (I-COPYMOVE-001 .. I-COPYMOVE-005) ---


@with_config(_STRICT)
class _Copymove001Before(TypedDict, total=False):
    dest_body: str | bytes
    src_body: str | bytes


@with_config(_STRICT)
class _Copymove001Op(TypedDict, total=False):
    expected_status: int
    expected_statuses: list[int]
    must_not_create_parent: bool
    preserve_dest: bool
    preserve_src: bool


@with_config(_STRICT)
class _StatusOnlyResp(TypedDict, total=False):
    status: int


@with_config(_STRICT)
class _Copymove001After(TypedDict, total=False):
    dest_body: str | bytes
    parent_exists: bool
    src_body: str | bytes


@with_config(_STRICT)
class _Copymove002Before(TypedDict, total=False):
    dest_body: str | bytes
    dest_etag: str
    src_body: str | bytes
    src_dead_props: dict[str, str]


@with_config(_STRICT)
class _Copymove002Op(TypedDict, total=False):
    dest_href: str
    method: str
    overwrote: bool
    src_href: str


@with_config(_STRICT)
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


@with_config(_STRICT)
class _Copymove003State(TypedDict, total=False):
    dest_members: dict[str, str | bytes]
    src_members: dict[str, str | bytes]


@with_config(_STRICT)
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


@with_config(_STRICT)
class _CopymoveCollectionResp(TypedDict, total=False):
    cache_control: str
    error_statuses: dict[str, int]
    status: int


@with_config(_STRICT)
class _Copymove004Before(TypedDict, total=False):
    dest_exists: bool
    dest_members: dict[str, str | bytes]
    src_dead_props: dict[str, str]
    src_exists: bool
    src_kind: str
    src_members: dict[str, str | bytes]


@with_config(_STRICT)
class _Copymove004Op(_CopymoveCollectionOpBase, total=False):
    depth: str


@with_config(_STRICT)
class _Copymove004After(TypedDict, total=False):
    dest_acl_copied: bool
    dest_dead_props: dict[str, str]
    dest_exists: bool
    dest_kind: str
    dest_locks_duplicated: bool
    dest_members: dict[str, str | bytes]
    src_exists: bool
    src_members: dict[str, str | bytes]


@with_config(_STRICT)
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


@with_config(_STRICT)
class _Copymove005Op(_CopymoveCollectionOpBase, total=False):
    expected_sync_changed: list[str]
    expected_sync_removed: list[str]


@with_config(_STRICT)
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


# --- DISCOVERY (I-DISCOVERY-001 .. I-DISCOVERY-006) ---


@with_config(_STRICT)
class _Discovery001Op(TypedDict, total=False):
    authenticated: bool
    expected_target: str
    kind: Literal["client_redirect", "well_known_request"]
    method: str
    redirect_status: int


@with_config(_STRICT)
class _Discovery001Resp(TypedDict, total=False):
    followed_target: str
    location: str | None
    status: int
    succeeded: bool
    www_authenticate: str | None


@with_config(_STRICT)
class _Discovery002Op(TypedDict, total=False):
    kind: Literal[
        "authenticated_propfind", "proppatch_protected", "unauthenticated_propfind"
    ]


@with_config(_STRICT)
class _Discovery002Resp(TypedDict, total=False):
    child_tags: list[str]
    href: str
    prop_status: int
    status: int


@with_config(_STRICT)
class _DiscoveryPrincipalUrlsAfter(TypedDict, total=False):
    principal_urls: list[str]


@with_config(_STRICT)
class _Discovery003Op(TypedDict, total=False):
    expect_calendar: bool
    kind: Literal["allprop_home_set", "calendar_resourcetype", "principal_home_set"]


@with_config(_STRICT)
class _Discovery003Resp(TypedDict, total=False):
    child_tags: list[str]
    hrefs: list[str]
    prop_status: int
    resourcetype: list[str]
    returned_prop_tags: list[str]
    status: int


@with_config(_STRICT)
class _Discovery004Op(TypedDict, total=False):
    kind: Literal["nested_calendar_forbidden", "resourcetype"]
    resource_kind: str


@with_config(_STRICT)
class _Discovery004Resp(TypedDict, total=False):
    prop_status: int
    resourcetype: list[str]
    status: int


@with_config(_STRICT)
class _ExistsAfter(TypedDict, total=False):
    exists: bool


@with_config(_STRICT)
class _Discovery005Op(TypedDict, total=False):
    acl_allows_read: bool
    auth_state: str
    kind: Literal["propfind_with_auth"]
    propname: bool
    requests_current_user_principal: bool
    target_kind: str


@with_config(_STRICT)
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


@with_config(_STRICT)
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


@with_config(_STRICT)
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


# --- FREEBUSY (I-FREEBUSY-001 .. I-FREEBUSY-002) ---


@with_config(_STRICT)
class _Freebusy001Op(TypedDict, total=False):
    expected_busy: list[_FreebusyIntervalPayload]
    kind: Literal["limit_exceeded", "open_time_range", "rollup"]
    query_end: str
    query_start: str


@with_config(_STRICT)
class _Freebusy001Resp(TypedDict, total=False):
    body: str | bytes
    content_type: str
    error_tag: str | None
    status: int


@with_config(_STRICT)
class _Freebusy002Op(TypedDict, total=False):
    kind: Literal["denied_opacity", "invalid_request", "resource_forbidden"]


# --- LOCK (I-LOCK-001 .. I-LOCK-004) ---


@with_config(_STRICT)
class _Lock001Op(TypedDict, total=False):
    expected_lock_count: int
    expected_owner_xml: str
    kind: Literal["lockdiscovery", "options", "proppatch_protected", "supportedlock"]


@with_config(_STRICT)
class _Lock001Resp(TypedDict, total=False):
    allow_methods: list[str]
    dav_tokens: list[str]
    error_xml: str
    lockdiscovery_xml: str
    propstat_status: int
    status: int
    supportedlock_xml: str


@with_config(_STRICT)
class _Lock002Before(TypedDict, total=False):
    existing_scopes: list[str]
    existing_tokens: list[str]
    in_scope_tokens: list[str]
    parent_exists: bool


@with_config(_STRICT)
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


@with_config(_STRICT)
class _Lock002Resp(TypedDict, total=False):
    body_xml: str
    lock_token_header: str | None
    status: int


@with_config(_STRICT)
class _Lock002After(TypedDict, total=False):
    active_tokens: list[str]
    exists_after_unlock: bool


@with_config(_STRICT)
class _Lock003Before(TypedDict, total=False):
    lock_creators: dict[str, str]
    lock_tokens: dict[str, str]
    locks: list[_LockSpecPayload]
    resources: dict[str, _LockResourcePayload]


@with_config(_STRICT)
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


@with_config(_STRICT)
class _LockBodyXmlResp(TypedDict, total=False):
    body_xml: str
    status: int


@with_config(_STRICT)
class _Lock004Before(TypedDict, total=False):
    collection_lock_depth: str
    collection_uri: str


@with_config(_STRICT)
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


@with_config(_STRICT)
class _Lock004Resp(TypedDict, total=False):
    body_xml: str
    multistatus_entries: dict[str, int]
    status: int


@with_config(_STRICT)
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


# --- MKCOL (I-MKCOL-001 .. I-MKCOL-002) ---


@with_config(_STRICT)
class _Mkcol001Op(TypedDict, total=False):
    expect_ordinary_collection: bool
    kind: Literal["already_mapped", "create", "denied"]


@with_config(_STRICT)
class _Mkcol001Resp(TypedDict, total=False):
    cache_control: str
    error_tag: str
    status: int


@with_config(_STRICT)
class _Mkcol001After(TypedDict, total=False):
    exists: bool
    members: list[str]
    resourcetype: list[str]


@with_config(_STRICT)
class _Mkcol002Op(TypedDict, total=False):
    kind: Literal["missing_ancestor", "nested_collection", "non_empty_body"]


@with_config(_STRICT)
class _Mkcol002Resp(TypedDict, total=False):
    cache_control: str
    status: int


@with_config(_STRICT)
class _Mkcol002After(TypedDict, total=False):
    ancestor_created: bool
    exists: bool


# --- PRECOND (I-PRECOND-001 .. I-PRECOND-005) ---


@with_config(_STRICT)
class _Precond001Op(TypedDict, total=False):
    expected_body: str | bytes


@with_config(_STRICT)
class _Precond001Resp(TypedDict, total=False):
    get_body: str | bytes
    get_content_type: str
    get_etag: str | None
    head_body_len: int
    head_content_type: str
    head_etag: str | None
    propfind_getetag: str | None


@with_config(_STRICT)
class _Precond002Before(TypedDict, total=False):
    body: str | bytes | None
    etag: str


@with_config(_STRICT)
class _Precond002Op(TypedDict, total=False):
    in_place: bool


@with_config(_STRICT)
class _Precond002After(TypedDict, total=False):
    body: str | bytes | None
    etag: str | None


@with_config(_STRICT)
class _Precond003Op(TypedDict, total=False):
    request_body: str | bytes


@with_config(_STRICT)
class _Precond003Resp(TypedDict, total=False):
    put_etag: str | None
    status: int


@with_config(_STRICT)
class _Precond003After(TypedDict, total=False):
    body: str | bytes
    etag: str


@with_config(_STRICT)
class _Precond004State(TypedDict, total=False):
    body: str | bytes | None
    etag: str | None
    exists: bool
    sync_token: str


@with_config(_STRICT)
class _Precond004Op(TypedDict, total=False):
    header: str
    method: str


@with_config(_STRICT)
class _Precond005State(TypedDict, total=False):
    resources: dict[str, _PrecondResourceValue]
    sync_token: str


@with_config(_STRICT)
class _Precond005Op(TypedDict, total=False):
    expected_error_tag: str


# --- PROPFIND (I-PROPFIND-001 .. I-PROPFIND-003) ---


@with_config(_STRICT)
class _Propfind001Op(TypedDict, total=False):
    bare_allprop: bool
    expected_forbidden: list[str]
    expected_found: list[str]
    expected_href: str
    expected_not_found: list[str]
    kind: Literal["allprop_and_include", "explicit_prop", "invalid_request"]
    malformed_xml: bool
    must_include_200: list[str]
    must_include_403: list[str]
    must_include_404: list[str]
    must_omit_200: list[str]


@with_config(_STRICT)
class _PropfindResp(TypedDict, total=False):
    content_type: str
    href: str
    propstats: list[_PropstatEntryPayload]
    status: int


@with_config(_STRICT)
class _Propfind002Op(TypedDict, total=False):
    creationdate_optional: bool
    expected_href: str
    expected_not_found: list[str]
    get_content_length: str
    get_content_type: str
    get_last_modified: str
    kind: Literal[
        "copy_new_creationdate",
        "getcontentlength_protected",
        "header_parity",
        "move_creationdate",
    ]
    require_creationdate_tag: bool
    sibling_props: list[str]
    source_creationdate: str


@with_config(_STRICT)
class _Propfind002Resp(TypedDict, total=False):
    content_type: str
    dest_creationdate: str
    href: str
    prop_statuses: dict[str, int]
    propstats: list[_PropstatEntryPayload]
    status: int


@with_config(_STRICT)
class _Propfind003Op(TypedDict, total=False):
    expect_getetag: bool
    expected_displayname: str
    expected_href: str
    expected_resourcetype: list[str]
    get_etag: str
    kind: Literal["core_metadata", "propname"]
    must_include: list[str]
    must_omit: list[str]


# --- PROPPATCH (I-PROPPATCH-001 .. I-PROPPATCH-002) ---


@with_config(_STRICT)
class _ProppatchDeadPropsState(TypedDict, total=False):
    dead_props: dict[str, str]


@with_config(_STRICT)
class _Proppatch001Op(TypedDict, total=False):
    expected_dead_props: dict[str, str]
    expected_props: list[str]
    failed_props: list[str]
    kind: Literal["atomic_failure", "success_state"]
    sibling_props: list[str]


@with_config(_STRICT)
class _Proppatch001Resp(TypedDict, total=False):
    prop_statuses: dict[str, int]
    status: int


@with_config(_STRICT)
class _Proppatch002Before(TypedDict, total=False):
    etag: str


@with_config(_STRICT)
class _Proppatch002Op(TypedDict, total=False):
    expected_xml: str
    kind: Literal["collection_sync_delta", "infoset_roundtrip", "member_etag_sync"]
    member_href: str


@with_config(_STRICT)
class _Proppatch002Resp(TypedDict, total=False):
    actual_xml: str
    status: int


@with_config(_STRICT)
class _Proppatch002After(TypedDict, total=False):
    etag: str
    sync_reported_hrefs: list[str]
    sync_status: int


# --- QUERY (I-QUERY-001 .. I-QUERY-016) ---


@with_config(_STRICT)
class _Query001Op(TypedDict, total=False):
    expected_values: dict[str, dict[str, str]]
    requested_hrefs: list[str]
    requested_props: list[str]


@with_config(_STRICT)
class _QueryEntriesResp(TypedDict, total=False):
    entries: list[_QueryEntryPayload]
    status: int


@with_config(_STRICT)
class _Query002Op(TypedDict, total=False):
    missing_hrefs: list[str]
    out_of_scope_hrefs: list[str]
    valid_hrefs: list[str]


@with_config(_STRICT)
class _QueryMatchedResp(TypedDict, total=False):
    body: str | bytes
    matched_hrefs: list[str]
    status: int


@with_config(_STRICT)
class _Query003Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["depth_zero_collection", "filter_match"]


@with_config(_STRICT)
class _Query004Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["invalid_range", "valid_range"]


@with_config(_STRICT)
class _Query005Op(TypedDict, total=False):
    expected_child_props: dict[str, list[str]]
    expected_expanded_hrefs: list[str]
    kind: Literal[
        "expand_denied", "expand_success", "invalid_request", "supported_report_set"
    ]


@with_config(_STRICT)
class _Query005Resp(TypedDict, total=False):
    expanded_response_hrefs: list[str]
    expanded_responses: list[_QueryExpandedResponsePayload]
    leaked_ok_props: list[str]
    remaining_hrefs: list[str]
    status: int
    supported_reports: list[str]
    target_status: int


@with_config(_STRICT)
class _Query006Op(TypedDict, total=False):
    collation: str | None
    expected_hrefs: list[str]
    kind: Literal["collation_match", "unsupported_collation"]
    negate_condition: bool


@with_config(_STRICT)
class _Query007Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "invalid_timezone", "invalid_timezone_xml", "timezone_query_resolution"
    ]


@with_config(_STRICT)
class _Query008Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["invalid_filter", "valid_filter"]


@with_config(_STRICT)
class _Query009Op(TypedDict, total=False):
    expected_200_props: dict[str, str]
    expected_404_props: list[str]
    expected_href: str


@with_config(_STRICT)
class _Query010Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "ordinary_collection_report",
        "supported_report_set_collection",
        "supported_report_set_resource",
    ]


@with_config(_STRICT)
class _Query011Op(TypedDict, total=False):
    bare_allprop: bool
    kind: Literal[
        "allprop_exclusion",
        "collation_set_prop",
        "propname",
        "protected_property_rejection",
    ]
    prop_tag: str
    property_tag: str
    supports_text_match_report: bool


@with_config(_STRICT)
class _Query011Resp(TypedDict, total=False):
    collations: list[str]
    error_conditions: list[str]
    invalid_children: list[str]
    prop_status: int
    returned_200_tags: list[str]
    root_attrs: dict[str, str]
    status: int


@with_config(_STRICT)
class _Query012Op(TypedDict, total=False):
    expected_ics: str
    expected_tree: _IcsTreeNode | None
    kind: Literal["full_object", "invalid_subset", "subset"]


@with_config(_STRICT)
class _Query012Resp(TypedDict, total=False):
    ics: str
    missing_colon_props: list[str]
    status: int
    tree: _IcsTreeNode | None


@with_config(_STRICT)
class _Query013Op(TypedDict, total=False):
    expected_instances: list[_QueryExpectedInstancePayload]
    kind: Literal["expand", "expansion_limit", "invalid_temporal"]


@with_config(_STRICT)
class _Query013Resp(TypedDict, total=False):
    components: list[_QueryComponentPayload]
    error_conditions: list[str]
    has_vtimezone: bool
    status: int


@with_config(_STRICT)
class _Query014Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal[
        "leaf_calendar_multiget_invalid_href",
        "leaf_calendar_multiget_valid",
        "leaf_calendar_query",
    ]


@with_config(_STRICT)
class _Query014Resp(TypedDict, total=False):
    matched_hrefs: list[str]
    status: int


@with_config(_STRICT)
class _Query015Op(TypedDict, total=False):
    expect_vtimezone: bool
    expected_freebusy: list[_FreebusyEntry]
    expected_masters: list[str]
    expected_other_props: list[list[str]]
    expected_overrides: list[_QueryOverridePayload]
    kind: Literal["limit_freebusy_set", "limit_recurrence_set"]


@with_config(_STRICT)
class _Query015Resp(TypedDict, total=False):
    freebusy: list[_FreebusyEntry]
    has_vtimezone: bool
    masters: list[str]
    other_props: list[list[str]]
    overrides: list[_QueryOverridePayload]
    status: int


@with_config(_STRICT)
class _Query016Op(TypedDict, total=False):
    expected_hrefs: list[str]
    kind: Literal["non_standard_filter"]


# --- SYNC (I-SYNC-001 .. I-SYNC-010) ---


@with_config(_STRICT)
class _Sync001Resp(TypedDict, total=False):
    propfind_sync_token: str
    report_sync_tokens: list[str]
    status: int


@with_config(_STRICT)
class _Sync002Before(TypedDict, total=False):
    deleted_hrefs: list[str]
    live_hrefs: list[str]


@with_config(_STRICT)
class _Sync002Resp(TypedDict, total=False):
    changed_hrefs: list[str]
    removed_hrefs: list[str]
    status: int


@with_config(_STRICT)
class _Sync003Before(TypedDict, total=False):
    expected_changed: list[str]
    expected_removed: list[str]


@with_config(_STRICT)
class _Sync003Resp(TypedDict, total=False):
    entries: list[_SyncEntryPayload]
    status: int


@with_config(_STRICT)
class _Sync004Op(TypedDict, total=False):
    depth: str | None
    kind: Literal["invalid_token", "marshalling"]
    sync_level: str | None


@with_config(_STRICT)
class _Sync005Before(TypedDict, total=False):
    collection_href: str
    expected_hrefs: list[str]


@with_config(_STRICT)
class _Sync005Op(TypedDict, total=False):
    limit: int


@with_config(_STRICT)
class _Sync005Resp(TypedDict, total=False):
    pages: list[_SyncPagePayload]
    top_level_error: _BodyStatusResp


@with_config(_STRICT)
class _Sync006Before(TypedDict, total=False):
    resources: dict[str, _SyncResourcePayload]
    sync_token: str


@with_config(_STRICT)
class _Sync006Op(TypedDict, total=False):
    expected_statuses: list[int]
    expected_submitted_tokens: list[str]
    if_header: str
    if_headers: list[str]
    request_uri: str


@with_config(_STRICT)
class _Sync006After(TypedDict, total=False):
    sync_token: str


@with_config(_STRICT)
class _SyncCacheState(TypedDict, total=False):
    cached_hrefs: list[str]
    sync_token: str | None


@with_config(_STRICT)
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


@with_config(_STRICT)
class _Sync007Resp(TypedDict, total=False):
    changed_hrefs: list[str]
    deleted_hrefs: list[str]


@with_config(_STRICT)
class _Sync007After(TypedDict, total=False):
    cached_hrefs: list[str]
    raised: bool
    sync_token: str | None


@with_config(_STRICT)
class _Sync008Op(TypedDict, total=False):
    collection_url: str
    initial_token: str
    kind: Literal["auto_paginate", "detect_507"]
    pages_xml: list[str | bytes]
    response_xml: str | bytes


@with_config(_STRICT)
class _Sync008Resp(TypedDict, total=False):
    changed: list[_SyncResourceRefPayload]
    deleted_hrefs: list[str]
    has_more: bool
    raised: bool
    sent_tokens: list[str]
    sync_token: str | None


@with_config(_STRICT)
class _Sync009Op(TypedDict, total=False):
    expected_changed: list[_SyncExpectedChangedPayload]
    expected_removed: list[str]


@with_config(_STRICT)
class _Sync009Resp(TypedDict, total=False):
    entries: list[_SyncEntryPayload]
    status: int
    sync_token: str


@with_config(_STRICT)
class _Sync010Before(TypedDict, total=False):
    cached_etags: dict[str, str]
    stored_token: str


@with_config(_STRICT)
class _Sync010Op(TypedDict, total=False):
    outcomes: list[_SyncOutcomePayload]


@with_config(_STRICT)
class _Sync010Resp(TypedDict, total=False):
    fallback_propfind: bool
    fetched_hrefs: list[str]
    path_used: str
    raised: bool
    sent_sync_tokens: list[str]


@with_config(_STRICT)
class _Uri001Op(TypedDict, total=False):
    expected_decoded: str
    expected_href: str
    expected_hrefs: list[str]
    expected_prefix: str
    expected_status: int


@with_config(_STRICT)
class _Uri001Resp(TypedDict, total=False):
    href: str
    hrefs: list[str]
    status: int


# --- Schema registry and validator ---


@dataclass(frozen=True)
class CheckObservationSchema:
    """Compiled strict Pydantic adapters for one predicate check's four payload slots."""

    before: TypeAdapter[Any]
    operation: TypeAdapter[Any]
    response: TypeAdapter[Any]
    after: TypeAdapter[Any]


_EMPTY_ADAPTER: TypeAdapter[Any] = TypeAdapter(_EmptyPayload)


def _schema(
    *,
    before: Any = None,
    operation: Any = None,
    response: Any = None,
    after: Any = None,
) -> CheckObservationSchema:
    return CheckObservationSchema(
        before=TypeAdapter(before) if before is not None else _EMPTY_ADAPTER,
        operation=TypeAdapter(operation) if operation is not None else _EMPTY_ADAPTER,
        response=TypeAdapter(response) if response is not None else _EMPTY_ADAPTER,
        after=TypeAdapter(after) if after is not None else _EMPTY_ADAPTER,
    )


CHECK_OBSERVATION_SCHEMAS: dict[str, CheckObservationSchema] = {
    # ACL
    "acl_privilege_tree_and_current_user_set": _schema(
        operation=_Acl001Op, response=_Acl001Resp
    ),
    "acl_live_properties_and_discovery": _schema(
        operation=_Acl002Op, response=_Acl002Resp
    ),
    "acl_method_replace_and_preconditions": _schema(
        before=_Acl003State,
        operation=_Acl003Op,
        response=_BodyStatusPayload,
        after=_Acl003State,
    ),
    "acl_evaluation_and_enforcement": _schema(
        before=_Acl004Before,
        operation=_Acl004Op,
        response=_BodyStatusPayload,
        after=_Acl004After,
    ),
    "acl_principal_url_property": _schema(
        before=_Acl005State,
        operation=_Acl005Op,
        response=_Acl005Resp,
        after=_Acl005State,
    ),
    "acl_principal_group_properties_read": _schema(
        operation=_Acl006Op, response=_Acl006Resp
    ),
    "acl_group_membership_evaluation": _schema(
        operation=_Acl007Op, response=_Acl007Resp
    ),
    "acl_client_principal_property_search": _schema(
        operation=_Acl008Op, response=_Acl008Resp
    ),
    "acl_principal_prop_set_query": _schema(
        operation=_Acl009Op, response=_AclEntriesResp
    ),
    "principal_match_query": _schema(operation=_Acl010Op, response=_AclEntriesResp),
    "principal_search_property_set_query": _schema(
        operation=_Acl011Op, response=_MatchedReportsResp
    ),
    "principal_property_search_query": _schema(
        operation=_Acl012Op, response=_Acl012Resp
    ),
    "acl_method_deny_and_invert_policies": _schema(
        before=_Acl003State,
        operation=_Acl013Op,
        response=_BodyStatusPayload,
        after=_Acl003State,
    ),
    "acl_principal_group_properties_write": _schema(
        before=_Acl014State,
        operation=_Acl014Op,
        response=_Acl014Resp,
        after=_Acl014State,
    ),
    "acl_principal_prop_set_access": _schema(operation=_Acl015Op, response=_Acl015Resp),
    "principal_match_targets_and_access": _schema(
        operation=_Acl016Op, response=_BodyStatusPayload
    ),
    "principal_search_property_set_errors": _schema(
        operation=_Acl017Op, response=_BodyStatusPayload
    ),
    "principal_property_search_targets_and_access": _schema(
        operation=_Acl018Op, response=_BodyStatusPayload
    ),
    "acl_free_busy_query_access": _schema(operation=_Acl019Op, response=_Acl019Resp),
    # CALPROP
    "calprop_calendar_description": _schema(
        operation=_Calprop001Op, response=_Calprop001Resp, after=_UnchangedAfter
    ),
    "calprop_supported_component_set": _schema(
        operation=_Calprop002Op, response=_Calprop002Resp, after=_CalpropWriteAfter
    ),
    "calprop_supported_calendar_data": _schema(
        operation=_Calprop003Op, response=_Calprop003Resp, after=_CalpropWriteAfter
    ),
    "calprop_calendar_timezone": _schema(
        operation=_Calprop004Op, response=_Calprop004Resp, after=_Calprop004After
    ),
    "calprop_max_resource_size": _schema(
        operation=_Calprop005Op, response=_Calprop005Resp, after=_CalpropWriteAfter
    ),
    # COPYMOVE
    "copymove_destination_and_overwrite": _schema(
        before=_Copymove001Before,
        operation=_Copymove001Op,
        response=_StatusOnlyResp,
        after=_Copymove001After,
    ),
    "copymove_state_props_and_sync": _schema(
        before=_Copymove002Before,
        operation=_Copymove002Op,
        after=_Copymove002After,
    ),
    "copymove_caldav_uid_precondition": _schema(
        before=_Copymove003State,
        operation=_Copymove003Op,
        response=_BodyStatusPayload,
        after=_Copymove003State,
    ),
    "collection_copy_semantics": _schema(
        before=_Copymove004Before,
        operation=_Copymove004Op,
        response=_CopymoveCollectionResp,
        after=_Copymove004After,
    ),
    "collection_move_semantics": _schema(
        before=_Copymove005Before,
        operation=_Copymove005Op,
        response=_CopymoveCollectionResp,
        after=_Copymove005After,
    ),
    # DISCOVERY
    "well_known_caldav_redirect": _schema(
        operation=_Discovery001Op, response=_Discovery001Resp
    ),
    "current_user_principal_semantics": _schema(
        operation=_Discovery002Op,
        response=_Discovery002Resp,
        after=_DiscoveryPrincipalUrlsAfter,
    ),
    "calendar_home_set_and_resourcetype": _schema(
        operation=_Discovery003Op, response=_Discovery003Resp
    ),
    "calendar_collection_semantics": _schema(
        operation=_Discovery004Op, response=_Discovery004Resp, after=_ExistsAfter
    ),
    "current_user_principal_auth_enforcement": _schema(
        operation=_Discovery005Op,
        response=_Discovery005Resp,
        after=_DiscoveryPrincipalUrlsAfter,
    ),
    "client_discovery_redirect_semantics": _schema(
        operation=_Discovery006Op, response=_Discovery006Resp
    ),
    # FREEBUSY
    "free_busy_query_rollup_and_bounds": _schema(
        operation=_Freebusy001Op, response=_Freebusy001Resp
    ),
    "free_busy_query_targets_and_errors": _schema(
        operation=_Freebusy002Op, response=_StatusOnlyResp
    ),
    # LOCK
    "lock_discovery_and_capabilities": _schema(
        operation=_Lock001Op, response=_Lock001Resp
    ),
    "lock_lifecycle_and_compatibility": _schema(
        before=_Lock002Before,
        operation=_Lock002Op,
        response=_Lock002Resp,
        after=_Lock002After,
    ),
    "lock_enforcement_and_if_header": _schema(
        before=_Lock003Before, operation=_Lock003Op, response=_LockBodyXmlResp
    ),
    "lock_collection_depth_and_copymove_lifecycle": _schema(
        before=_Lock004Before,
        operation=_Lock004Op,
        response=_Lock004Resp,
        after=_Lock004After,
    ),
    # MKCOL
    "mkcol_creation_and_access": _schema(
        operation=_Mkcol001Op, response=_Mkcol001Resp, after=_Mkcol001After
    ),
    "mkcol_ancestors_and_body_validation": _schema(
        operation=_Mkcol002Op, response=_Mkcol002Resp, after=_Mkcol002After
    ),
    # PRECOND
    "precond_strong_etag_and_getetag_consistency": _schema(
        operation=_Precond001Op, response=_Precond001Resp
    ),
    "precond_etag_not_reused_for_different_body": _schema(
        before=_Precond002Before, operation=_Precond002Op, after=_Precond002After
    ),
    "precond_put_etag_octet_equality": _schema(
        operation=_Precond003Op, response=_Precond003Resp, after=_Precond003After
    ),
    "precond_failed_condition_returns_412_and_preserves_state": _schema(
        before=_Precond004State,
        operation=_Precond004Op,
        response=_StatusOnlyResp,
        after=_Precond004State,
    ),
    "precond_caldav_domain_rejection_preserves_collection": _schema(
        before=_Precond005State,
        operation=_Precond005Op,
        response=_BodyStatusPayload,
        after=_Precond005State,
    ),
    # PROPFIND
    "propfind_multistatus_and_grammar": _schema(
        operation=_Propfind001Op, response=_PropfindResp
    ),
    "standard_live_metadata": _schema(
        operation=_Propfind002Op, response=_Propfind002Resp
    ),
    "propfind_propname_and_core_metadata": _schema(
        operation=_Propfind003Op, response=_PropfindResp
    ),
    # PROPPATCH
    "proppatch_atomicity_and_ordering": _schema(
        before=_ProppatchDeadPropsState,
        operation=_Proppatch001Op,
        response=_Proppatch001Resp,
        after=_ProppatchDeadPropsState,
    ),
    "proppatch_persistence_and_etag_sync": _schema(
        before=_Proppatch002Before,
        operation=_Proppatch002Op,
        response=_Proppatch002Resp,
        after=_Proppatch002After,
    ),
    # QUERY
    "query_multiget_depth_and_prop_projection": _schema(
        operation=_Query001Op, response=_QueryEntriesResp
    ),
    "query_multiget_scoping_and_error_format": _schema(
        operation=_Query002Op, response=_QueryEntriesResp
    ),
    "query_calendar_depth_and_filters": _schema(
        operation=_Query003Op, response=_QueryMatchedResp
    ),
    "query_calendar_time_range_semantics": _schema(
        operation=_Query004Op, response=_QueryMatchedResp
    ),
    "query_expand_property_report": _schema(
        operation=_Query005Op, response=_Query005Resp
    ),
    "query_text_match_collations": _schema(
        operation=_Query006Op, response=_QueryMatchedResp
    ),
    "query_calendar_timezone_override": _schema(
        operation=_Query007Op, response=_QueryMatchedResp
    ),
    "query_calendar_valid_filter_rules": _schema(
        operation=_Query008Op, response=_QueryMatchedResp
    ),
    "query_calendar_requested_props": _schema(
        operation=_Query009Op, response=_QueryEntriesResp
    ),
    "query_report_advertisement_and_ordinary_collections": _schema(
        operation=_Query010Op, response=_MatchedReportsResp
    ),
    "query_supported_collation_set": _schema(
        operation=_Query011Op, response=_Query011Resp, after=_UnchangedAfter
    ),
    "query_calendar_data_subsetting": _schema(
        operation=_Query012Op, response=_Query012Resp
    ),
    "query_calendar_data_expand": _schema(
        operation=_Query013Op, response=_Query013Resp
    ),
    "query_leaf_resource_reports": _schema(
        operation=_Query014Op, response=_Query014Resp
    ),
    "query_calendar_data_limit_sets": _schema(
        operation=_Query015Op, response=_Query015Resp
    ),
    "query_non_standard_filter_policy": _schema(
        operation=_Query016Op, response=_QueryMatchedResp
    ),
    # SYNC
    "sync_token_uri_and_property_consistency": _schema(response=_Sync001Resp),
    "sync_initial_complete_unique_no_tombstones": _schema(
        before=_Sync002Before, response=_Sync002Resp
    ),
    "sync_incremental_delta_wire_shape_and_collapse": _schema(
        before=_Sync003Before, response=_Sync003Resp
    ),
    "sync_token_validity_and_marshalling": _schema(
        operation=_Sync004Op, response=_BodyStatusPayload
    ),
    "sync_limit_truncation_and_convergence": _schema(
        before=_Sync005Before, operation=_Sync005Op, response=_Sync005Resp
    ),
    "sync_token_in_if_header": _schema(
        before=_Sync006Before,
        operation=_Sync006Op,
        response=_StatusOnlyResp,
        after=_Sync006After,
    ),
    "sync_client_tombstone_handling": _schema(
        before=_SyncCacheState,
        operation=_Sync007Op,
        response=_Sync007Resp,
        after=_Sync007After,
    ),
    "sync_client_truncation_handling": _schema(
        operation=_Sync008Op, response=_Sync008Resp
    ),
    "sync_collection_requested_props": _schema(
        operation=_Sync009Op, response=_Sync009Resp
    ),
    "sync_client_valid_token_retry": _schema(
        before=_Sync010Before,
        operation=_Sync010Op,
        response=_Sync010Resp,
        after=_SyncCacheState,
    ),
    # URI
    "uri_percent_encoding_roundtrip": _schema(
        operation=_Uri001Op, response=_Uri001Resp
    ),
}


def validate_observation(
    check_name: str,
    *,
    before: dict[str, Any] | None,
    operation: dict[str, Any] | None,
    response: dict[str, Any] | None,
    after: dict[str, Any] | None,
) -> None:
    """Validate non-`None` observation slots for `check_name` without replacing them."""
    schema = CHECK_OBSERVATION_SCHEMAS[check_name]
    for payload, adapter in (
        (before, schema.before),
        (operation, schema.operation),
        (response, schema.response),
        (after, schema.after),
    ):
        if payload is not None:
            adapter.validate_python(payload)
