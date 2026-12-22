"""Meta-tests verifying all spec invariants are well-formed and non-vacuous.

Every `tests/spec/invariants/I-*.json` file MUST:
1. Pass Pydantic schema validation and byte-for-byte RFC citation checks.
2. Reference a registered predicate in `INVARIANT_REGISTRY` (and every
   registered predicate must be referenced by at least one invariant).
3. Pass every `positive_example` (0 violations) and fail every `negative_example`
   (>= 1 violation) so no predicate can silently become vacuous.
"""

from __future__ import annotations

from typing import Any

import pytest

from .invariant_registry import (
    INVARIANT_REGISTRY,
    evaluate_invariant,
    is_strong_etag,
    is_valid_uri,
    is_weak_etag,
)
from .invariant_schema import InvariantExample, SpecInvariant, load_all_invariants
from .oracle_policy import (
    ICALDAV_SERVER_POLICY,
    AclAllpropMode,
    AclDeniedExistenceMode,
    AclDenySupportMode,
    AclInvertSupportMode,
    CollectionLockConflictMode,
    CopyDeadPropertiesMode,
    DeleteMissingIfMatchMode,
    FailedMutationSyncTokenMode,
    IdenticalPutEtagMode,
    IfHeaderEtagComparisonMode,
    LockDiscoveryOwnerMode,
    LockDiscoveryTokenMode,
    LockErrorConditionMode,
    LockRootMode,
    LockSharedSupportMode,
    LockUnmappedUrlMode,
    MemberProppatchEtagMode,
    MultigetOutOfScopeMode,
    NonStandardFilterSupportMode,
    PutEtagMode,
    SyncLevelMissingMode,
    UnauthenticatedDeniedMode,
    UnlockNonCreatorMode,
    policy_from_modes,
)

ALL_INVARIANTS = load_all_invariants()


def test_invariants_loaded_and_bidirectionally_registered() -> None:
    """Every loaded invariant is registered and every registered check is used."""
    assert ALL_INVARIANTS, "Expected at least one invariant in tests/spec/invariants/"
    used_checks = {inv.check for inv in ALL_INVARIANTS}
    for inv in ALL_INVARIANTS:
        if inv.check not in INVARIANT_REGISTRY:
            raise AssertionError(
                f"{inv.id} references unregistered check {inv.check!r}"
            )
    unused = set(INVARIANT_REGISTRY) - used_checks
    assert unused == set(), f"Unreferenced predicates in INVARIANT_REGISTRY: {unused}"


def _positive_params() -> list[Any]:
    return [
        pytest.param(inv, ex, id=f"{inv.id}::pos::{ex.name}")
        for inv in ALL_INVARIANTS
        for ex in inv.positive_examples
    ]


def _negative_params() -> list[Any]:
    return [
        pytest.param(inv, ex, id=f"{inv.id}::neg::{ex.name}")
        for inv in ALL_INVARIANTS
        for ex in inv.negative_examples
    ]


@pytest.mark.parametrize(("inv", "example"), _positive_params())
def test_invariant_positive_examples_pass(
    inv: SpecInvariant, example: InvariantExample
) -> None:
    """Every positive example MUST satisfy its invariant with zero violations."""
    violations = evaluate_invariant(inv.check, example, policy=ICALDAV_SERVER_POLICY)
    if violations:
        raise AssertionError(
            f"{inv.id} positive example {example.name!r} failed: {violations}"
        )


@pytest.mark.parametrize(("inv", "example"), _negative_params())
def test_invariant_negative_examples_fail(
    inv: SpecInvariant, example: InvariantExample
) -> None:
    """Every negative example MUST violate its invariant (canary against vacuity)."""
    violations = evaluate_invariant(inv.check, example, policy=ICALDAV_SERVER_POLICY)
    if not violations:
        raise AssertionError(
            f"{inv.id} negative example {example.name!r} unexpectedly passed (vacuous predicate)"
        )


@pytest.mark.parametrize(
    ("value", "strong", "weak"),
    [
        ('"abc123"', True, False),
        ('""', True, False),
        ('W/"abc123"', False, True),
        ('W/""', False, True),
        ('W/"', False, False),
        ('w/"abc"', False, False),
        ("abc123", False, False),
        ('"a b"', False, False),
        ('"a\r\nb"', False, False),
        ('"a\x00b"', False, False),
        ('"a\x7fb"', False, False),
        ('"🔥"', False, False),
        ('W/"a"b"', False, False),
        (None, False, False),
    ],
)
def test_etag_syntax_validators(value: object, strong: bool, weak: bool) -> None:
    """RFC 9110 §8.8.3 strong and weak ETag syntax checks reject malformed tags."""
    assert is_strong_etag(value) is strong
    assert is_weak_etag(value) is weak


@pytest.mark.parametrize("put_etag", [None, 'W/"e1"'], ids=["omitted", "weak"])
def test_policy_put_etag_mode(put_etag: str | None) -> None:
    """PutEtagMode toggles RETURN_STRONG vs OMIT_ALLOWED on octet-equal PUT."""
    ex = InvariantExample(
        name="weak-or-missing-etag",
        operation={"request_body": "ICS"},
        response={"status": 201, "put_etag": put_etag},
        after={"body": "ICS", "etag": '"e1"'},
    )
    strict = policy_from_modes({"put_etag_mode": PutEtagMode.RETURN_STRONG.value})
    permissive = policy_from_modes({"put_etag_mode": PutEtagMode.OMIT_ALLOWED.value})
    assert evaluate_invariant("precond_put_etag_octet_equality", ex, policy=strict)
    assert (
        evaluate_invariant("precond_put_etag_octet_equality", ex, policy=permissive)
        == []
    )


def test_precond_003_rejects_invalid_after_etag_and_mixed_body_types() -> None:
    """I-PRECOND-003 requires strong GET ETag and matching body types."""
    permissive = policy_from_modes({"put_etag_mode": PutEtagMode.OMIT_ALLOWED.value})
    bad_after = InvariantExample(
        name="weak-after-etag",
        operation={"request_body": "ICS"},
        response={"status": 201, "put_etag": None},
        after={"body": "ICS", "etag": 'W/"weak"'},
    )
    assert evaluate_invariant(
        "precond_put_etag_octet_equality", bad_after, policy=permissive
    )

    mixed_types = InvariantExample(
        name="bytes-vs-str",
        operation={"request_body": b"ICS"},
        response={"status": 201, "put_etag": '"e1"'},
        after={"body": "ICS", "etag": '"e1"'},
    )
    assert evaluate_invariant(
        "precond_put_etag_octet_equality", mixed_types, policy=ICALDAV_SERVER_POLICY
    )


def test_policy_identical_put_etag_mode() -> None:
    """IdenticalPutEtagMode toggles STABLE vs MAY_ROTATE on in-place identical-body PUT."""
    ex = InvariantExample(
        name="rotated-etag-identical-body",
        before={"body": "ICS", "etag": '"e1"'},
        operation={"in_place": True},
        after={"body": "ICS", "etag": '"e2"'},
    )
    stable = policy_from_modes(
        {"identical_put_etag_mode": IdenticalPutEtagMode.STABLE.value}
    )
    may_rotate = policy_from_modes(
        {"identical_put_etag_mode": IdenticalPutEtagMode.MAY_ROTATE.value}
    )
    assert evaluate_invariant(
        "precond_etag_not_reused_for_different_body", ex, policy=stable
    )
    assert (
        evaluate_invariant(
            "precond_etag_not_reused_for_different_body", ex, policy=may_rotate
        )
        == []
    )


def test_policy_delete_missing_if_match_mode() -> None:
    """DeleteMissingIfMatchMode toggles RETURN_412 vs RETURN_404 only for If-Match."""
    ex = InvariantExample(
        name="delete-missing-404",
        before={"exists": False, "body": None, "etag": None},
        operation={"method": "DELETE", "header": "If-Match"},
        response={"status": 404},
        after={"exists": False, "body": None, "etag": None},
    )
    pol_412 = policy_from_modes(
        {"delete_missing_if_match_mode": DeleteMissingIfMatchMode.RETURN_412.value}
    )
    pol_404 = policy_from_modes(
        {"delete_missing_if_match_mode": DeleteMissingIfMatchMode.RETURN_404.value}
    )
    assert evaluate_invariant(
        "precond_failed_condition_returns_412_and_preserves_state", ex, policy=pol_412
    )
    assert (
        evaluate_invariant(
            "precond_failed_condition_returns_412_and_preserves_state",
            ex,
            policy=pol_404,
        )
        == []
    )

    # Non-If-Match header on missing DELETE MUST still require 412 even under RETURN_404
    ex_other_header = InvariantExample(
        name="delete-missing-other-header",
        before={"exists": False, "body": None, "etag": None},
        operation={"method": "DELETE", "header": "If"},
        response={"status": 404},
        after={"exists": False, "body": None, "etag": None},
    )
    assert evaluate_invariant(
        "precond_failed_condition_returns_412_and_preserves_state",
        ex_other_header,
        policy=pol_404,
    )


@pytest.mark.parametrize(
    ("check_name", "example"),
    [
        (
            "precond_failed_condition_returns_412_and_preserves_state",
            InvariantExample(
                name="i004-advanced-token",
                before={
                    "exists": True,
                    "body": "ICS",
                    "etag": '"e1"',
                    "sync_token": "t1",
                },
                operation={"method": "PUT", "header": "If-Match"},
                response={"status": 412},
                after={
                    "exists": True,
                    "body": "ICS",
                    "etag": '"e1"',
                    "sync_token": "t2",
                },
            ),
        ),
        (
            "precond_caldav_domain_rejection_preserves_collection",
            InvariantExample(
                name="i005-advanced-token",
                before={
                    "resources": {"/work/a.ics": ['"e1"', "ICS"]},
                    "sync_token": "t1",
                },
                operation={
                    "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
                },
                response={
                    "status": 409,
                    "body": '<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><C:no-uid-conflict/></D:error>',
                },
                after={
                    "resources": {"/work/a.ics": ['"e1"', "ICS"]},
                    "sync_token": "t2",
                },
            ),
        ),
    ],
    ids=["I-PRECOND-004", "I-PRECOND-005"],
)
def test_policy_failed_mutation_sync_token_mode(
    check_name: str, example: InvariantExample
) -> None:
    """FailedMutationSyncTokenMode toggles UNCHANGED vs MAY_ADVANCE on 004 and 005."""
    strict = policy_from_modes(
        {"failed_mutation_sync_token_mode": FailedMutationSyncTokenMode.UNCHANGED.value}
    )
    permissive = policy_from_modes(
        {
            "failed_mutation_sync_token_mode": FailedMutationSyncTokenMode.MAY_ADVANCE.value
        }
    )
    assert evaluate_invariant(check_name, example, policy=strict)
    assert evaluate_invariant(check_name, example, policy=permissive) == []


def test_sync_token_asymmetry_rejected_under_unchanged_policy() -> None:
    """Missing sync_token on one side fails loudly under UNCHANGED policy."""
    ex = InvariantExample(
        name="asymmetric-sync-token",
        before={"exists": True, "body": "ICS", "etag": '"e1"'},
        response={"status": 412},
        after={"exists": True, "body": "ICS", "etag": '"e1"', "sync_token": "t2"},
    )
    assert evaluate_invariant(
        "precond_failed_condition_returns_412_and_preserves_state",
        ex,
        policy=ICALDAV_SERVER_POLICY,
    )


def test_policy_from_modes_rejects_unknown_mode_or_option() -> None:
    """Unknown policy mode names or option values raise ValueError loudly."""
    with pytest.raises(ValueError, match="Unknown policy mode"):
        policy_from_modes({"nonexistent_mode": "X"})
    with pytest.raises(ValueError, match="Invalid option"):
        policy_from_modes({"put_etag_mode": "BOGUS"})


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("data:,1", True),
        ("http://example.com/sync/42", True),
        ("urn:uuid:12345", True),
        ("http://example.com/sync/%20token", True),
        ("not-a-uri", False),
        ("data:", False),
        ("123:bad-scheme", False),
        ("data:,has space", False),
        ("data:,\x00", False),
        ("http://example.com/\x7f", False),
        ("http://example.com/>(<bad>", False),
        ('http://example.com/"quote"', False),
        ("data:,🔥", False),
        ("http://example.com/%ZZ", False),
        ("http://example.com/sync#frag", False),
        ("", False),
        (None, False),
    ],
)
def test_sync_token_uri_validator(value: object, expected: bool) -> None:
    """RFC 6578 §3.2 / RFC 3986 §4.3 absolute-URI validator rejects malformed tokens."""
    assert is_valid_uri(value) is expected


@pytest.mark.parametrize(
    ("sync_level", "depth", "strict_status", "appendix_a_status"),
    [
        ("1", "0", 207, 207),
        ("1", None, 207, 207),
        ("infinite", "0", 207, 207),
        ("1", "1", 400, 400),
        ("1", "infinity", 400, 400),
        ("infinity", "0", 400, 400),
        (None, "1", 400, 207),
        (None, "infinity", 400, 207),
        (None, "0", 400, 400),
        (None, None, 400, 400),
    ],
    ids=[
        "level1-depth0",
        "level1-depth-absent",
        "level-infinite-depth0",
        "level1-depth1-always-400",
        "level1-depth-infinity-always-400",
        "invalid-level-infinity",
        "omitted-depth1",
        "omitted-depth-infinity",
        "omitted-depth0-always-400",
        "omitted-depth-absent-always-400",
    ],
)
def test_policy_sync_level_missing_mode(
    sync_level: str | None,
    depth: str | None,
    strict_status: int,
    appendix_a_status: int,
) -> None:
    """SyncLevelMissingMode enforces the exact RFC 6578 §3.2/§3.3 & Appendix A matrix."""
    strict = policy_from_modes(
        {"sync_level_missing_mode": SyncLevelMissingMode.STRICT_REQUIRED.value}
    )
    app_a = policy_from_modes(
        {"sync_level_missing_mode": SyncLevelMissingMode.APPENDIX_A_FALLBACK.value}
    )
    op = {"kind": "marshalling", "sync_level": sync_level, "depth": depth}

    assert (
        evaluate_invariant(
            "sync_token_validity_and_marshalling",
            InvariantExample(
                name="strict", operation=op, response={"status": strict_status}
            ),
            policy=strict,
        )
        == []
    )
    assert (
        evaluate_invariant(
            "sync_token_validity_and_marshalling",
            InvariantExample(
                name="appendix-a", operation=op, response={"status": appendix_a_status}
            ),
            policy=app_a,
        )
        == []
    )


def test_policy_multiget_out_of_scope_mode() -> None:
    """MultigetOutOfScopeMode toggles RETURN_404 vs RETURN_403 only for out-of-scope hrefs."""
    ex_out_403 = InvariantExample(
        name="out-of-scope-403",
        operation={"missing_hrefs": [], "out_of_scope_hrefs": ["/cal-b/other.ics"]},
        response={
            "status": 207,
            "entries": [
                {
                    "href": "/cal-b/other.ics",
                    "propstat_count": 0,
                    "direct_statuses": ["HTTP/1.1 403 Forbidden"],
                }
            ],
        },
    )
    ex_out_404 = InvariantExample(
        name="out-of-scope-404",
        operation={"missing_hrefs": [], "out_of_scope_hrefs": ["/cal-b/other.ics"]},
        response={
            "status": 207,
            "entries": [
                {
                    "href": "/cal-b/other.ics",
                    "propstat_count": 0,
                    "direct_statuses": ["HTTP/1.1 404 Not Found"],
                }
            ],
        },
    )
    ex_missing_403 = InvariantExample(
        name="in-scope-missing-must-remain-404",
        operation={"missing_hrefs": ["/cal-a/missing.ics"], "out_of_scope_hrefs": []},
        response={
            "status": 207,
            "entries": [
                {
                    "href": "/cal-a/missing.ics",
                    "propstat_count": 0,
                    "direct_statuses": ["HTTP/1.1 403 Forbidden"],
                }
            ],
        },
    )
    pol_404 = policy_from_modes(
        {"multiget_out_of_scope_mode": MultigetOutOfScopeMode.RETURN_404.value}
    )
    pol_403 = policy_from_modes(
        {"multiget_out_of_scope_mode": MultigetOutOfScopeMode.RETURN_403.value}
    )
    assert evaluate_invariant(
        "query_multiget_scoping_and_error_format", ex_out_403, policy=pol_404
    )
    assert (
        evaluate_invariant(
            "query_multiget_scoping_and_error_format", ex_out_403, policy=pol_403
        )
        == []
    )
    assert evaluate_invariant(
        "query_multiget_scoping_and_error_format", ex_out_404, policy=pol_403
    )
    assert (
        evaluate_invariant(
            "query_multiget_scoping_and_error_format", ex_out_404, policy=pol_404
        )
        == []
    )
    # In-scope missing href MUST remain 404 even under RETURN_403
    assert evaluate_invariant(
        "query_multiget_scoping_and_error_format", ex_missing_403, policy=pol_403
    )


def test_policy_non_standard_filter_support_mode() -> None:
    """NonStandardFilterSupportMode toggles EVALUATE vs REJECT_UNSUPPORTED only for X-* filters."""
    ex_eval = InvariantExample(
        name="non-standard-filter-207-evaluated",
        operation={"kind": "non_standard_filter", "expected_hrefs": ["/work/ev1.ics"]},
        response={"status": 207, "matched_hrefs": ["/work/ev1.ics"]},
    )
    ex_reject = InvariantExample(
        name="non-standard-filter-403-supported-filter",
        operation={"kind": "non_standard_filter", "expected_hrefs": ["/work/ev1.ics"]},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><C:supported-filter/></D:error>',
        },
    )
    ex_std_reject = InvariantExample(
        name="standard-filter-403-forbidden",
        operation={"kind": "filter_match", "expected_hrefs": ["/work/ev1.ics"]},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><C:supported-filter/></D:error>',
        },
    )
    pol_eval = policy_from_modes(
        {
            "non_standard_filter_support_mode": NonStandardFilterSupportMode.EVALUATE.value
        }
    )
    pol_reject = policy_from_modes(
        {
            "non_standard_filter_support_mode": NonStandardFilterSupportMode.REJECT_UNSUPPORTED.value
        }
    )
    assert (
        evaluate_invariant("query_calendar_depth_and_filters", ex_eval, policy=pol_eval)
        == []
    )
    assert evaluate_invariant(
        "query_calendar_depth_and_filters", ex_eval, policy=pol_reject
    )
    assert (
        evaluate_invariant(
            "query_calendar_depth_and_filters", ex_reject, policy=pol_reject
        )
        == []
    )
    assert evaluate_invariant(
        "query_calendar_depth_and_filters", ex_reject, policy=pol_eval
    )
    # Standard filter_match MUST still require evaluation even under REJECT_UNSUPPORTED
    assert evaluate_invariant(
        "query_calendar_depth_and_filters", ex_std_reject, policy=pol_reject
    )


def test_policy_member_proppatch_etag_mode() -> None:
    """MemberProppatchEtagMode toggles PRESERVE vs MAY_CHANGE; ETag change still requires sync reporting."""
    ex_rotated_reported = InvariantExample(
        name="member-proppatch-etag-rotated-and-synced",
        before={"etag": '"e1"'},
        operation={"kind": "member_etag_sync", "member_href": "/work/a.ics"},
        after={"etag": '"e2"', "sync_reported_hrefs": ["/work/a.ics"]},
    )
    ex_rotated_unreported = InvariantExample(
        name="member-proppatch-etag-rotated-not-synced",
        before={"etag": '"e1"'},
        operation={"kind": "member_etag_sync", "member_href": "/work/a.ics"},
        after={"etag": '"e2"', "sync_reported_hrefs": []},
    )
    pol_preserve = policy_from_modes(
        {"member_proppatch_etag_mode": MemberProppatchEtagMode.PRESERVE.value}
    )
    pol_may_change = policy_from_modes(
        {"member_proppatch_etag_mode": MemberProppatchEtagMode.MAY_CHANGE.value}
    )
    assert evaluate_invariant(
        "proppatch_persistence_and_etag_sync", ex_rotated_reported, policy=pol_preserve
    )
    assert (
        evaluate_invariant(
            "proppatch_persistence_and_etag_sync",
            ex_rotated_reported,
            policy=pol_may_change,
        )
        == []
    )
    # Unconditional RFC 6578 §3.5.1: ETag rotation without sync-collection report MUST fail even under MAY_CHANGE
    assert evaluate_invariant(
        "proppatch_persistence_and_etag_sync",
        ex_rotated_unreported,
        policy=pol_may_change,
    )


def test_policy_copy_dead_properties_mode() -> None:
    """CopyDeadPropertiesMode toggles DUPLICATE vs MAY_OMIT for COPY only; MOVE always requires exact props."""
    ex_copy_omitted = InvariantExample(
        name="copy-unmapped-omitted-dead-props",
        before={"src_body": "ICS", "src_dead_props": {"{urn:x}a": "1"}},
        operation={
            "method": "COPY",
            "overwrote": False,
            "src_href": "/a/1.ics",
            "dest_href": "/b/1.ics",
        },
        after={
            "src_exists": True,
            "src_body": "ICS",
            "dest_exists": True,
            "dest_body": "ICS",
            "dest_etag": '"e1"',
            "dest_dead_props": {},
            "src_sync_changed": [],
            "src_sync_removed": [],
            "dest_sync_changed": ["/b/1.ics"],
            "dest_sync_removed": [],
        },
    )
    ex_copy_overwrite_in_place = InvariantExample(
        name="copy-overwrite-in-place-keeps-existing-dest-prop",
        before={
            "src_body": "ICS-NEW",
            "src_dead_props": {"{urn:x}src": "1"},
            "dest_body": "ICS-OLD",
            "dest_etag": '"e-old"',
        },
        operation={
            "method": "COPY",
            "overwrote": True,
            "src_href": "/a/1.ics",
            "dest_href": "/b/1.ics",
        },
        after={
            "src_exists": True,
            "src_body": "ICS-NEW",
            "dest_exists": True,
            "dest_body": "ICS-NEW",
            "dest_etag": '"e-new"',
            "dest_dead_props": {"{urn:x}src": "1", "{urn:x}preexisting": "kept"},
            "src_sync_changed": [],
            "src_sync_removed": [],
            "dest_sync_changed": ["/b/1.ics"],
            "dest_sync_removed": [],
        },
    )
    ex_move_omitted = InvariantExample(
        name="move-omitted-dead-props",
        before={"src_body": "ICS", "src_dead_props": {"{urn:x}a": "1"}},
        operation={
            "method": "MOVE",
            "overwrote": False,
            "src_href": "/a/1.ics",
            "dest_href": "/b/1.ics",
        },
        after={
            "src_exists": False,
            "dest_exists": True,
            "dest_body": "ICS",
            "dest_etag": '"e1"',
            "dest_dead_props": {},
            "src_sync_changed": [],
            "src_sync_removed": ["/a/1.ics"],
            "dest_sync_changed": ["/b/1.ics"],
            "dest_sync_removed": [],
        },
    )
    pol_dup = policy_from_modes(
        {"copy_dead_properties_mode": CopyDeadPropertiesMode.DUPLICATE.value}
    )
    pol_omit = policy_from_modes(
        {"copy_dead_properties_mode": CopyDeadPropertiesMode.MAY_OMIT.value}
    )
    assert evaluate_invariant(
        "copymove_state_props_and_sync", ex_copy_omitted, policy=pol_dup
    )
    assert (
        evaluate_invariant(
            "copymove_state_props_and_sync", ex_copy_omitted, policy=pol_omit
        )
        == []
    )
    # RFC 4918 §9.8.4: in-place COPY Overwrite:T may preserve pre-existing destination props
    assert (
        evaluate_invariant(
            "copymove_state_props_and_sync", ex_copy_overwrite_in_place, policy=pol_dup
        )
        == []
    )
    # RFC 4918 §9.9.1: MOVE MUST move dead properties even under CopyDeadPropertiesMode.MAY_OMIT
    assert evaluate_invariant(
        "copymove_state_props_and_sync", ex_move_omitted, policy=pol_omit
    )


def test_policy_acl_allprop_mode() -> None:
    """AclAllpropMode toggles EXCLUDE vs MAY_INCLUDE for Section 5 ACL props in allprop."""
    ex_leaked = InvariantExample(
        name="allprop-with-acl-props",
        operation={"kind": "allprop"},
        response={
            "status": 207,
            "returned_props": [
                "{DAV:}resourcetype",
                "{DAV:}owner",
                "{DAV:}current-user-privilege-set",
            ],
        },
    )
    pol_exclude = policy_from_modes({"acl_allprop_mode": AclAllpropMode.EXCLUDE.value})
    pol_include = policy_from_modes(
        {"acl_allprop_mode": AclAllpropMode.MAY_INCLUDE.value}
    )
    assert evaluate_invariant(
        "acl_live_properties_and_discovery", ex_leaked, policy=pol_exclude
    )
    assert (
        evaluate_invariant(
            "acl_live_properties_and_discovery", ex_leaked, policy=pol_include
        )
        == []
    )


def test_policy_acl_deny_and_invert_modes() -> None:
    """AclDenySupportMode and AclInvertSupportMode toggle grant-only/deny-before-grant/no-invert."""
    grant_then_deny = [
        {
            "principal": "/principals/user/",
            "invert": False,
            "action": "grant",
            "privileges": ["{DAV:}all"],
        },
        {
            "principal": "unauthenticated",
            "invert": False,
            "action": "deny",
            "privileges": ["{DAV:}read"],
        },
    ]
    deny_then_grant = list(reversed(grant_then_deny))
    invert_aces = [
        {
            "principal": "/principals/user/",
            "invert": True,
            "action": "deny",
            "privileges": ["{DAV:}write"],
        }
    ]
    ex_grant_only_reject = InvariantExample(
        name="grant-only-reject",
        before={"acl_aces": []},
        operation={"kind": "deny_ace", "requested_aces": grant_then_deny},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:"><D:grant-only/></D:error>',
        },
        after={"acl_aces": []},
    )
    ex_dbg_reject = InvariantExample(
        name="deny-before-grant-reject",
        before={"acl_aces": []},
        operation={"kind": "deny_ace", "requested_aces": grant_then_deny},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:"><D:deny-before-grant/></D:error>',
        },
        after={"acl_aces": []},
    )
    ex_dbg_accept = InvariantExample(
        name="deny-before-grant-accept",
        before={"acl_aces": []},
        operation={"kind": "deny_ace", "requested_aces": deny_then_grant},
        response={"status": 200},
        after={"acl_aces": deny_then_grant},
    )
    ex_no_invert_reject = InvariantExample(
        name="no-invert-reject",
        before={"acl_aces": []},
        operation={"kind": "invert_ace", "requested_aces": invert_aces},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:"><D:no-invert/></D:error>',
        },
        after={"acl_aces": []},
    )
    pol_grant_only = policy_from_modes(
        {"acl_deny_support_mode": AclDenySupportMode.GRANT_ONLY.value}
    )
    pol_dbg = policy_from_modes(
        {"acl_deny_support_mode": AclDenySupportMode.DENY_BEFORE_GRANT.value}
    )
    pol_no_invert = policy_from_modes(
        {"acl_invert_support_mode": AclInvertSupportMode.NO_INVERT.value}
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions",
            ex_grant_only_reject,
            policy=pol_grant_only,
        )
        == []
    )
    assert evaluate_invariant(
        "acl_method_semantics_and_preconditions",
        ex_grant_only_reject,
        policy=ICALDAV_SERVER_POLICY,
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions", ex_dbg_reject, policy=pol_dbg
        )
        == []
    )
    assert evaluate_invariant(
        "acl_method_semantics_and_preconditions",
        ex_dbg_reject,
        policy=ICALDAV_SERVER_POLICY,
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions", ex_dbg_accept, policy=pol_dbg
        )
        == []
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions",
            ex_no_invert_reject,
            policy=pol_no_invert,
        )
        == []
    )
    assert evaluate_invariant(
        "acl_method_semantics_and_preconditions",
        ex_no_invert_reject,
        policy=ICALDAV_SERVER_POLICY,
    )
    # Grant-only list passes under GRANT_ONLY and DENY_BEFORE_GRANT
    grant_only_aces = [grant_then_deny[0]]
    ex_grant_only_ok = InvariantExample(
        name="grant-only-list-ok",
        before={"acl_aces": []},
        operation={"kind": "replace_aces", "requested_aces": grant_only_aces},
        response={"status": 200},
        after={"acl_aces": grant_only_aces},
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions",
            ex_grant_only_ok,
            policy=pol_grant_only,
        )
        == []
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions", ex_grant_only_ok, policy=pol_dbg
        )
        == []
    )
    # Inverted deny ACE under GRANT_ONLY + SUPPORT_INVERT must reject with grant-only
    ex_invert_deny_rejected = InvariantExample(
        name="invert-deny-rejected-under-grant-only",
        before={"acl_aces": []},
        operation={"kind": "invert_ace", "requested_aces": invert_aces},
        response={
            "status": 403,
            "body": '<D:error xmlns:D="DAV:"><D:grant-only/></D:error>',
        },
        after={"acl_aces": []},
    )
    assert (
        evaluate_invariant(
            "acl_method_semantics_and_preconditions",
            ex_invert_deny_rejected,
            policy=pol_grant_only,
        )
        == []
    )


def test_acl_enforcement_policy_modes() -> None:
    """I-ACL-004 honors AclDeniedExistenceMode and UnauthenticatedDeniedMode policy toggles."""
    ex_404 = InvariantExample(
        name="denied-404-existence",
        operation={
            "kind": "method_access",
            "expected_allowed": False,
            "required_privilege": "{DAV:}read",
        },
        response={"status": 404},
    )
    ex_401 = InvariantExample(
        name="unauthenticated-401-challenge",
        operation={
            "kind": "method_access",
            "expected_allowed": False,
            "authenticated": False,
        },
        response={"status": 401},
    )
    pol_404 = policy_from_modes(
        {"acl_denied_existence_mode": AclDeniedExistenceMode.MAY_RETURN_404.value}
    )
    pol_401 = policy_from_modes(
        {"unauthenticated_denied_mode": UnauthenticatedDeniedMode.CHALLENGE_401.value}
    )
    assert (
        evaluate_invariant("acl_evaluation_and_enforcement", ex_404, policy=pol_404)
        == []
    )
    assert evaluate_invariant(
        "acl_evaluation_and_enforcement", ex_404, policy=ICALDAV_SERVER_POLICY
    )
    assert (
        evaluate_invariant("acl_evaluation_and_enforcement", ex_401, policy=pol_401)
        == []
    )
    assert evaluate_invariant(
        "acl_evaluation_and_enforcement", ex_401, policy=ICALDAV_SERVER_POLICY
    )


def test_lock_discovery_policy_modes() -> None:
    """I-LOCK-001 honors LockSharedSupportMode, LockDiscoveryOwnerMode, LockDiscoveryTokenMode, LockErrorConditionMode."""
    ex_excl_only = InvariantExample(
        name="supportedlock-exclusive-only",
        operation={"kind": "supportedlock"},
        response={
            "status": 200,
            "supportedlock_xml": (
                '<D:supportedlock xmlns:D="DAV:">'
                "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>"
                "<D:locktype><D:write/></D:locktype></D:lockentry>"
                "</D:supportedlock>"
            ),
        },
    )
    pol_excl = policy_from_modes(
        {"lock_shared_support_mode": LockSharedSupportMode.EXCLUSIVE_ONLY.value}
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities", ex_excl_only, policy=pol_excl
        )
        == []
    )
    assert evaluate_invariant(
        "lock_discovery_and_capabilities", ex_excl_only, policy=ICALDAV_SERVER_POLICY
    )

    ex_omitted_owner_token = InvariantExample(
        name="lockdiscovery-omitted-owner-and-token",
        operation={
            "kind": "lockdiscovery",
            "expected_lock_count": 1,
            "expected_owner_xml": '<D:owner xmlns:D="DAV:">alice</D:owner>',
        },
        response={
            "status": 200,
            "lockdiscovery_xml": (
                '<D:lockdiscovery xmlns:D="DAV:"><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope>"
                "<D:depth>0</D:depth>"
                "<D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery>"
            ),
        },
    )
    pol_omit = policy_from_modes(
        {
            "lock_discovery_owner_mode": LockDiscoveryOwnerMode.MAY_OMIT_OWNER.value,
            "lock_discovery_token_mode": LockDiscoveryTokenMode.MAY_OMIT_LOCKTOKEN.value,
        }
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities", ex_omitted_owner_token, policy=pol_omit
        )
        == []
    )
    assert evaluate_invariant(
        "lock_discovery_and_capabilities",
        ex_omitted_owner_token,
        policy=ICALDAV_SERVER_POLICY,
    )

    ex_no_err_xml = InvariantExample(
        name="proppatch-403-no-error-xml",
        operation={"kind": "proppatch_protected"},
        response={"status": 207, "propstat_status": 403},
    )
    pol_no_err = policy_from_modes(
        {"lock_error_condition_mode": LockErrorConditionMode.MAY_OMIT_XML_ERROR.value}
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities", ex_no_err_xml, policy=pol_no_err
        )
        == []
    )
    assert evaluate_invariant(
        "lock_discovery_and_capabilities", ex_no_err_xml, policy=ICALDAV_SERVER_POLICY
    )


def test_lock_lifecycle_policy_modes() -> None:
    """I-LOCK-002 honors LockSharedSupportMode, LockUnmappedUrlMode, and UnlockNonCreatorMode."""
    ex_shared_rejected = InvariantExample(
        name="shared-rejected-exclusive-only",
        before={"parent_exists": True, "existing_scopes": [], "existing_tokens": []},
        operation={"kind": "lock_create", "scope": "shared", "depth": "0"},
        response={"status": 412},
    )
    pol_excl = policy_from_modes(
        {"lock_shared_support_mode": LockSharedSupportMode.EXCLUSIVE_ONLY.value}
    )
    assert (
        evaluate_invariant(
            "lock_lifecycle_and_compatibility", ex_shared_rejected, policy=pol_excl
        )
        == []
    )
    assert evaluate_invariant(
        "lock_lifecycle_and_compatibility",
        ex_shared_rejected,
        policy=ICALDAV_SERVER_POLICY,
    )

    ex_unmapped_201 = InvariantExample(
        name="unmapped-creates-empty-201",
        operation={"kind": "lock_unmapped", "depth": "0"},
        response={
            "status": 201,
            "lock_token_header": "<urn:uuid:33333333-3333-3333-3333-333333333333>",
            "body_xml": (
                '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope>"
                "<D:depth>0</D:depth>"
                "<D:locktoken><D:href>urn:uuid:33333333-3333-3333-3333-333333333333</D:href></D:locktoken>"
                "<D:lockroot><D:href>/col/new.txt</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery></D:prop>"
            ),
        },
        after={"exists_after_unlock": True},
    )
    pol_create_201 = policy_from_modes(
        {"lock_unmapped_url_mode": LockUnmappedUrlMode.CREATE_EMPTY_201.value}
    )
    assert (
        evaluate_invariant(
            "lock_lifecycle_and_compatibility", ex_unmapped_201, policy=pol_create_201
        )
        == []
    )
    assert evaluate_invariant(
        "lock_lifecycle_and_compatibility",
        ex_unmapped_201,
        policy=ICALDAV_SERVER_POLICY,
    )

    ex_lnr = InvariantExample(
        name="unmapped-lnr",
        operation={"kind": "lock_unmapped", "depth": "0"},
        response={
            "status": 200,
            "lock_token_header": "<urn:uuid:44444444-4444-4444-4444-444444444444>",
            "body_xml": (
                '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope>"
                "<D:depth>0</D:depth>"
                "<D:locktoken><D:href>urn:uuid:44444444-4444-4444-4444-444444444444</D:href></D:locktoken>"
                "<D:lockroot><D:href>/col/lnr.txt</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery></D:prop>"
            ),
        },
        after={"exists_after_unlock": False},
    )
    pol_lnr = policy_from_modes(
        {"lock_unmapped_url_mode": LockUnmappedUrlMode.LOCK_NULL_RESOURCE.value}
    )
    assert (
        evaluate_invariant("lock_lifecycle_and_compatibility", ex_lnr, policy=pol_lnr)
        == []
    )
    assert evaluate_invariant(
        "lock_lifecycle_and_compatibility", ex_lnr, policy=ICALDAV_SERVER_POLICY
    )

    ex_admin_unlock = InvariantExample(
        name="non-creator-unlock-with-privilege",
        before={"in_scope_tokens": ["urn:uuid:11111111-1111-1111-1111-111111111111"]},
        operation={
            "kind": "unlock",
            "lock_token_header": "<urn:uuid:11111111-1111-1111-1111-111111111111>",
            "is_creator": False,
            "has_unlock_privilege": True,
        },
        response={"status": 204},
        after={"active_tokens": []},
    )
    pol_creator_only = policy_from_modes(
        {"unlock_non_creator_mode": UnlockNonCreatorMode.CREATOR_ONLY.value}
    )
    assert (
        evaluate_invariant(
            "lock_lifecycle_and_compatibility",
            ex_admin_unlock,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )
    assert evaluate_invariant(
        "lock_lifecycle_and_compatibility", ex_admin_unlock, policy=pol_creator_only
    )

    # Pretty-printed XML with indentation tail after <D:owner> must still pass Infoset check
    ex_pretty_owner = InvariantExample(
        name="pretty-printed-owner-infoset",
        operation={
            "kind": "lockdiscovery",
            "expected_lock_count": 1,
            "expected_owner_xml": '<D:owner xmlns:D="DAV:"><D:href>mailto:a@example.com</D:href></D:owner>',
        },
        response={
            "status": 200,
            "lockdiscovery_xml": (
                '<D:lockdiscovery xmlns:D="DAV:">\n'
                "  <D:activelock>\n"
                "    <D:locktype><D:write/></D:locktype>\n"
                "    <D:lockscope><D:exclusive/></D:lockscope>\n"
                "    <D:depth>0</D:depth>\n"
                "    <D:owner><D:href>mailto:a@example.com</D:href></D:owner>\n"
                "    <D:locktoken><D:href>urn:uuid:11111111-1111-1111-1111-111111111111</D:href></D:locktoken>\n"
                "    <D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot>\n"
                "  </D:activelock>\n"
                "</D:lockdiscovery>"
            ),
        },
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities",
            ex_pretty_owner,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )

    # Shared LOCK response returning a sibling shared lock with a different owner must pass
    ex_multi_shared = InvariantExample(
        name="multi-shared-different-owner",
        before={
            "parent_exists": True,
            "existing_scopes": ["shared"],
            "existing_tokens": ["urn:uuid:11111111-1111-1111-1111-111111111111"],
        },
        operation={
            "kind": "lock_create",
            "scope": "shared",
            "depth": "0",
            "owner_xml": '<D:owner xmlns:D="DAV:">bob</D:owner>',
        },
        response={
            "status": 200,
            "lock_token_header": "<urn:uuid:22222222-2222-2222-2222-222222222222>",
            "body_xml": (
                '<D:prop xmlns:D="DAV:"><D:lockdiscovery>'
                "<D:activelock><D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:shared/></D:lockscope><D:depth>0</D:depth>"
                "<D:owner>alice</D:owner>"
                "<D:locktoken><D:href>urn:uuid:11111111-1111-1111-1111-111111111111</D:href></D:locktoken>"
                "<D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot></D:activelock>"
                "<D:activelock><D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:shared/></D:lockscope><D:depth>0</D:depth>"
                "<D:owner>bob</D:owner>"
                "<D:locktoken><D:href>urn:uuid:22222222-2222-2222-2222-222222222222</D:href></D:locktoken>"
                "<D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot></D:activelock>"
                "</D:lockdiscovery></D:prop>"
            ),
        },
    )
    assert (
        evaluate_invariant(
            "lock_lifecycle_and_compatibility",
            ex_multi_shared,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )

    # LOCK refresh that alters Depth (must be ignored per RFC 4918 §9.10.2) must fail
    ex_refresh_depth_changed = InvariantExample(
        name="refresh-depth-overwritten",
        before={"in_scope_tokens": ["urn:uuid:11111111-1111-1111-1111-111111111111"]},
        operation={
            "kind": "lock_refresh",
            "if_token": "urn:uuid:11111111-1111-1111-1111-111111111111",
            "expected_depth": "infinity",
        },
        response={
            "status": 200,
            "body_xml": (
                '<D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>"
                "<D:locktoken><D:href>urn:uuid:11111111-1111-1111-1111-111111111111</D:href></D:locktoken>"
                "<D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery></D:prop>"
            ),
        },
    )
    assert evaluate_invariant(
        "lock_lifecycle_and_compatibility",
        ex_refresh_depth_changed,
        policy=ICALDAV_SERVER_POLICY,
    )

    # RFC 4918 §18.2: OPTIONS without an Allow header is compliant if DAV includes 1 and 2
    ex_opts_no_allow = InvariantExample(
        name="options-without-allow-header",
        operation={"kind": "options"},
        response={"status": 200, "dav_tokens": ["1", "2"]},
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities",
            ex_opts_no_allow,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )

    # RFC 4918 §14.12: MAY_OMIT_LOCKROOT permits omitted <DAV:lockroot>
    ex_no_lockroot = InvariantExample(
        name="lockdiscovery-omitted-lockroot",
        operation={"kind": "lockdiscovery", "expected_lock_count": 1},
        response={
            "status": 200,
            "lockdiscovery_xml": (
                '<D:lockdiscovery xmlns:D="DAV:"><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>"
                "<D:locktoken><D:href>urn:uuid:11111111-1111-1111-1111-111111111111</D:href></D:locktoken>"
                "</D:activelock></D:lockdiscovery>"
            ),
        },
    )
    pol_omit_root = policy_from_modes(
        {"lock_root_mode": LockRootMode.MAY_OMIT_LOCKROOT.value}
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities", ex_no_lockroot, policy=pol_omit_root
        )
        == []
    )
    assert evaluate_invariant(
        "lock_discovery_and_capabilities", ex_no_lockroot, policy=ICALDAV_SERVER_POLICY
    )

    # RFC 4918 §14.17: empty client <DAV:owner/> is exempted from Infoset preservation
    ex_empty_owner = InvariantExample(
        name="empty-client-owner-exempt",
        operation={
            "kind": "lockdiscovery",
            "expected_lock_count": 1,
            "expected_owner_xml": '<D:owner xmlns:D="DAV:"/>',
        },
        response={
            "status": 200,
            "lockdiscovery_xml": (
                '<D:lockdiscovery xmlns:D="DAV:"><D:activelock>'
                "<D:locktype><D:write/></D:locktype>"
                "<D:lockscope><D:exclusive/></D:lockscope><D:depth>0</D:depth>"
                "<D:owner>server-default</D:owner>"
                "<D:locktoken><D:href>urn:uuid:11111111-1111-1111-1111-111111111111</D:href></D:locktoken>"
                "<D:lockroot><D:href>/cal/ev.ics</D:href></D:lockroot>"
                "</D:activelock></D:lockdiscovery>"
            ),
        },
    )
    assert (
        evaluate_invariant(
            "lock_discovery_and_capabilities",
            ex_empty_owner,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )

    # RFC 4918 §9.10.2: LOCK refresh missing If header expects 400 (not 412)
    ex_refresh_no_if = InvariantExample(
        name="refresh-missing-if-400",
        before={"in_scope_tokens": ["urn:uuid:11111111-1111-1111-1111-111111111111"]},
        operation={"kind": "lock_refresh"},
        response={"status": 400},
    )
    assert (
        evaluate_invariant(
            "lock_lifecycle_and_compatibility",
            ex_refresh_no_if,
            policy=ICALDAV_SERVER_POLICY,
        )
        == []
    )


def test_lock_enforcement_and_collection_policy_modes() -> None:
    """I-LOCK-003..004 honor IfHeaderEtagComparisonMode and CollectionLockConflictMode."""
    # Weak ETag matching in If header: fails under STRONG, passes under WEAK
    ex_weak_etag = InvariantExample(
        name="if-header-weak-etag-match",
        before={
            "resources": {"/cal/ev.ics": {"exists": True, "etag": '"e1"', "tokens": []}}
        },
        operation={
            "kind": "if_header_eval",
            "request_uri": "/cal/ev.ics",
            "if_header": '([W/"e1"])',
        },
        response={"status": 200},
    )
    pol_weak = policy_from_modes(
        {"if_header_etag_comparison_mode": IfHeaderEtagComparisonMode.WEAK.value}
    )
    assert (
        evaluate_invariant(
            "lock_enforcement_and_if_header", ex_weak_etag, policy=pol_weak
        )
        == []
    )
    assert evaluate_invariant(
        "lock_enforcement_and_if_header", ex_weak_etag, policy=ICALDAV_SERVER_POLICY
    )

    # Top-level Tagged-list disjunction: second tagged list succeeds -> overall true (§10.4.3)
    ex_tagged_or = InvariantExample(
        name="if-header-tagged-list-disjunction",
        before={
            "resources": {
                "/cal/a.ics": {"exists": True, "etag": '"e1"', "tokens": []},
                "/cal/b.ics": {"exists": True, "etag": '"e2"', "tokens": []},
            }
        },
        operation={
            "kind": "if_header_eval",
            "request_uri": "/cal/a.ics",
            "if_header": '</cal/a.ics> (["wrong"]) </cal/b.ics> (["e2"])',
        },
        response={"status": 204},
    )
    assert (
        evaluate_invariant(
            "lock_enforcement_and_if_header", ex_tagged_or, policy=ICALDAV_SERVER_POLICY
        )
        == []
    )

    # CollectionLockConflictMode: MULTISTATUS_207_MAY_OMIT_424 and DIRECT_423
    ex_207_no_424 = InvariantExample(
        name="conflict-207-without-424",
        operation={
            "kind": "collection_lock_conflict",
            "request_uri": "/cal/",
            "conflicting_descendant": "/cal/ev.ics",
        },
        response={"status": 207, "multistatus_entries": {"/cal/ev.ics": 423}},
        after={"collection_locked": False},
    )
    pol_omit_424 = policy_from_modes(
        {
            "collection_lock_conflict_mode": CollectionLockConflictMode.MULTISTATUS_207_MAY_OMIT_424.value
        }
    )
    assert (
        evaluate_invariant(
            "lock_collection_depth_and_copymove_lifecycle",
            ex_207_no_424,
            policy=pol_omit_424,
        )
        == []
    )
    assert evaluate_invariant(
        "lock_collection_depth_and_copymove_lifecycle",
        ex_207_no_424,
        policy=ICALDAV_SERVER_POLICY,
    )

    ex_direct_423 = InvariantExample(
        name="conflict-direct-423",
        operation={
            "kind": "collection_lock_conflict",
            "request_uri": "/cal/",
            "conflicting_descendant": "/cal/ev.ics",
        },
        response={
            "status": 423,
            "body_xml": '<D:error xmlns:D="DAV:"><D:no-conflicting-lock><D:href>/cal/ev.ics</D:href></D:no-conflicting-lock></D:error>',
        },
        after={"collection_locked": False},
    )
    pol_direct = policy_from_modes(
        {"collection_lock_conflict_mode": CollectionLockConflictMode.DIRECT_423.value}
    )
    assert (
        evaluate_invariant(
            "lock_collection_depth_and_copymove_lifecycle",
            ex_direct_423,
            policy=pol_direct,
        )
        == []
    )
    assert evaluate_invariant(
        "lock_collection_depth_and_copymove_lifecycle",
        ex_direct_423,
        policy=ICALDAV_SERVER_POLICY,
    )

    # RFC 4918 §2/§10.4.2: case-insensitive "NOT", invalid Coded-URL, and invalid Resource-Tag
    ex_case_not = InvariantExample(
        name="if-header-case-insensitive-not",
        before={
            "resources": {"/cal/ev.ics": {"exists": True, "etag": '"e1"', "tokens": []}}
        },
        operation={
            "kind": "if_header_eval",
            "request_uri": "/cal/ev.ics",
            "if_header": '(NOT ["wrong"])',
        },
        response={"status": 200},
    )
    assert (
        evaluate_invariant(
            "lock_enforcement_and_if_header", ex_case_not, policy=ICALDAV_SERVER_POLICY
        )
        == []
    )

    for bad_if in ("(<not-a-uri>)", '</cal/../ev.ics> (["e1"])'):
        ex_bad_if = InvariantExample(
            name=f"if-header-invalid-{bad_if}",
            before={"resources": {}},
            operation={
                "kind": "if_header_eval",
                "request_uri": "/cal/ev.ics",
                "if_header": bad_if,
            },
            response={"status": 400},
        )
        assert (
            evaluate_invariant(
                "lock_enforcement_and_if_header",
                ex_bad_if,
                policy=ICALDAV_SERVER_POLICY,
            )
            == []
        )
