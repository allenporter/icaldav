"""Unit and canary tests for strict per-check observation payload schemas."""

from __future__ import annotations

import subprocess
import sys
import types
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from ..invariant_registry import evaluate_invariant, evaluate_raw
from ..invariant_schema import InvariantExample, InvariantScope, SpecInvariant
from ..observation_schemas import _merge_module_schemas
from ..observation_schemas.common import CheckObservationSchema, schema
from ..oracle_policy import ICALDAV_SERVER_POLICY
from ..schema import AuthorityLevel


@pytest.mark.parametrize(
    ("check", "kwargs"),
    [
        (
            "precond_failed_condition_returns_412_and_preserves_state",
            {
                "before": {"exists": True, "etag": '"e1"', "exizts": True},
                "operation": {"method": "PUT"},
                "response": {"status": 412},
            },
        ),
        (
            "mkcol_creation_and_access",
            {
                "operation": {"kind": "create", "expect_ordinary": True},
                "response": {"status": 201, "cache_control": "no-store"},
            },
        ),
        (
            "mkcol_creation_and_access",
            {
                "operation": {"kind": "create"},
                "response": {"status": 201, "headers": {"cache-control": "no-store"}},
            },
        ),
        (
            "mkcol_creation_and_access",
            {
                "operation": {"kind": "create"},
                "response": {"status": 201, "cache_control": "no-store"},
                "after": {"created": True},
            },
        ),
    ],
    ids=["before-typo", "operation-typo", "response-typo", "after-typo"],
)
def test_evaluate_raw_rejects_unknown_keys_in_every_slot(
    check: str, kwargs: dict[str, dict[str, object]]
) -> None:
    """Misspelled or unknown keys fail loudly with ValidationError in all four slots."""
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        evaluate_raw(check, policy=ICALDAV_SERVER_POLICY, **kwargs)


def test_evaluate_invariant_rejects_cross_check_keys() -> None:
    """A valid key from another check in the same RFC group is rejected."""
    ex = InvariantExample(
        name="cross-check-method",
        operation={"method": "PUT", "request_body": b"ICS"},
        response={"status": 201, "put_etag": '"e1"'},
        after={"body": b"ICS", "etag": '"e1"'},
    )
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        evaluate_invariant(
            "precond_put_etag_octet_equality", ex, policy=ICALDAV_SERVER_POLICY
        )


@pytest.mark.parametrize(
    ("kwargs", "error_fragment"),
    [
        (
            {
                "operation": {"kind": "create"},
                "response": {"status": "201", "cache_control": "no-store"},
            },
            "valid integer",
        ),
        (
            {
                "operation": {"kind": "create"},
                "response": {"status": True, "cache_control": "no-store"},
            },
            "valid integer",
        ),
        (
            {
                "operation": {"kind": "create"},
                "response": {"status": None, "cache_control": "no-store"},
            },
            "valid integer",
        ),
        (
            {
                "operation": {"kind": "create"},
                "response": {"status": 201, "cache_control": "no-store"},
                "after": {"exists": True, "resourcetype": ("{DAV:}collection",)},
            },
            "valid list",
        ),
        (
            {
                "operation": {"kind": "non_empty_body"},
                "response": {"status": 415, "cache_control": "no-store"},
            },
            "Input should be 'already_mapped', 'create' or 'denied'",
        ),
    ],
    ids=[
        "str-as-int",
        "bool-as-int",
        "none-on-non-nullable",
        "tuple-as-list",
        "other-check-op-kind",
    ],
)
def test_strict_validation_rejects_coercion_nulls_and_wrong_kind(
    kwargs: dict[str, dict[str, object]], error_fragment: str
) -> None:
    """Strict mode forbids silent coercions, unexpected None, and foreign op kinds."""
    with pytest.raises(ValidationError, match=error_fragment):
        evaluate_raw(
            "mkcol_creation_and_access", policy=ICALDAV_SERVER_POLICY, **kwargs
        )


def test_empty_slot_allows_empty_dict_and_rejects_keys() -> None:
    """Unused payload slots accept None or {} and reject any key."""
    assert (
        evaluate_raw(
            "free_busy_query_targets_and_errors",
            policy=ICALDAV_SERVER_POLICY,
            before={},
            operation={"kind": "invalid_request"},
            response={"status": 400},
            after={},
        )
        == []
    )
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        evaluate_raw(
            "free_busy_query_targets_and_errors",
            policy=ICALDAV_SERVER_POLICY,
            before={"unexpected": True},
            operation={"kind": "invalid_request"},
            response={"status": 400},
        )


def test_spec_invariant_validates_examples_against_check_schema() -> None:
    """SpecInvariant.model_validate rejects malformed example payloads at load time."""
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        SpecInvariant.model_validate(
            {
                "id": "I-MKCOL-999",
                "title": "Test",
                "scope": InvariantScope.TRANSITION,
                "authority": AuthorityLevel.POLICY,
                "statement": "Clean statement.",
                "rationale": "Clean rationale.",
                "check": "mkcol_creation_and_access",
                "positive_examples": [
                    {
                        "name": "bad-key",
                        "operation": {"kind": "create"},
                        "response": {"status": 201, "statuz": 201},
                    }
                ],
                "negative_examples": [
                    {
                        "name": "bad",
                        "operation": {"kind": "create"},
                        "response": {"status": 500},
                    }
                ],
            }
        )


def test_observation_schemas_is_clean_room() -> None:
    """Importing `tests.spec.observation_schemas` MUST NOT load `icaldav` or `aiohttp`."""
    code = (
        "import sys; "
        "import tests.spec.observation_schemas; "
        "leaked = sorted(m for m in sys.modules if m == 'icaldav' or m.startswith('icaldav.') "
        "or m == 'aiohttp' or m.startswith('aiohttp.')); "
        "assert not leaked, f'Clean-room leak: {leaked}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Clean-room import check failed:\n{proc.stderr}"


def test_precond_005_accepts_none_etag_tuple_and_rejects_bad_pairs() -> None:
    """I-PRECOND-005 allows `(None, bytes)` live snapshots and rejects malformed pairs."""
    assert (
        evaluate_raw(
            "precond_caldav_domain_rejection_preserves_collection",
            policy=ICALDAV_SERVER_POLICY,
            before={"resources": {"/a.ics": (None, b"ICS")}, "sync_token": "data:,1"},
            operation={
                "expected_error_tag": "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"
            },
            response={
                "status": 403,
                "body": (
                    '<D:error xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
                    "<C:no-uid-conflict/></D:error>"
                ),
            },
            after={"resources": {"/a.ics": (None, b"ICS")}, "sync_token": "data:,1"},
        )
        == []
    )
    for bad in (["only-one"], ['"e1"', "a", "extra"], [b"bytes-etag", "ICS"]):
        with pytest.raises(ValidationError):
            evaluate_raw(
                "precond_caldav_domain_rejection_preserves_collection",
                policy=ICALDAV_SERVER_POLICY,
                before={"resources": {"/a.ics": bad}, "sync_token": "data:,1"},
                operation={"expected_error_tag": "{DAV:}error"},
                response={"status": 403, "body": '<D:error xmlns:D="DAV:"/>'},
            )


@pytest.mark.parametrize(
    ("check", "kwargs", "error_fragment"),
    [
        (
            "acl_method_replace_and_preconditions",
            {
                "before": {
                    "acl_aces": [
                        {
                            "principal": "/p/",
                            "invert": False,
                            "action": "grant",
                            "privileges": ["{DAV:}read"],
                            "extra_key": 1,
                        }
                    ]
                }
            },
            "Extra inputs are not permitted",
        ),
        (
            "acl_principal_prop_set_query",
            {
                "operation": {
                    "kind": "prop_set_query",
                    "expected_props_by_href": {"/a": {"ok_props": {"k": 123}}},
                }
            },
            "valid string",
        ),
        (
            "propfind_multistatus_and_grammar",
            {
                "response": {
                    "status": 207,
                    "propstats": [{"status": "200", "props": []}],
                }
            },
            "valid integer",
        ),
        (
            "query_calendar_data_subsetting",
            {
                "operation": {
                    "kind": "subset",
                    "expected_tree": {
                        "name": "VCALENDAR",
                        "properties": [["VERSION", {}, 2.0]],
                        "components": [],
                    },
                }
            },
            "valid string",
        ),
        (
            "query_calendar_data_subsetting",
            {
                "operation": {
                    "kind": "subset",
                    "expected_tree": {
                        "name": "VCALENDAR",
                        "properties": [["VERSION", "2.0", {}]],
                        "components": [],
                    },
                }
            },
            "Expected 3-element",
        ),
        (
            "query_calendar_data_subsetting",
            {
                "operation": {
                    "kind": "subset",
                    "expected_tree": {
                        "name": "VCALENDAR",
                        "properties": [],
                        "components": [
                            {
                                "name": "VEVENT",
                                "properties": [],
                                "components": [],
                                "extra": 1,
                            }
                        ],
                    },
                }
            },
            "Extra inputs are not permitted",
        ),
        (
            "query_calendar_data_limit_sets",
            {
                "response": {
                    "status": 207,
                    "freebusy": [[123, ["20060102T100000Z/20060102T120000Z"]]],
                }
            },
            "valid string",
        ),
        (
            "sync_client_valid_token_retry",
            {
                "operation": {
                    "outcomes": [
                        {"status": 207, "resources": [{"href": "/a", "etga": "e1"}]}
                    ]
                }
            },
            "Extra inputs are not permitted",
        ),
    ],
    ids=[
        "nested-acl-ace-extra",
        "nested-acl-expected-props-type",
        "nested-propstat-status-coercion",
        "nested-ics-property-triple-type",
        "nested-ics-property-triple-order",
        "nested-ics-component-extra",
        "nested-freebusy-entry-type",
        "nested-sync-outcome-resource-typo",
    ],
)
def test_nested_payload_schemas_enforce_strict_extra_forbid(
    check: str, kwargs: dict[str, dict[str, object]], error_fragment: str
) -> None:
    """Nested TypedDicts and tuple/list validators enforce strict types and reject extra keys."""
    with pytest.raises(ValidationError, match=error_fragment):
        evaluate_raw(check, policy=ICALDAV_SERVER_POLICY, **kwargs)


def test_dynamic_schema_discovery_rejects_duplicate_check_name() -> None:
    """Duplicate check keys across schema submodules fail loudly during registration."""
    fake_name = "tests.spec.observation_schemas._dup_canary"
    fake_module = types.ModuleType(fake_name)
    fake_module.__dict__["SCHEMAS"] = {"dup_check": schema()}
    existing: dict[str, CheckObservationSchema] = {"dup_check": schema()}
    with (
        patch.dict(sys.modules, {fake_name: fake_module}),
        pytest.raises(ValueError, match="Duplicate observation schema 'dup_check'"),
    ):
        _merge_module_schemas(existing, "_dup_canary")
