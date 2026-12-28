"""Meta-tests verifying all spec invariants are well-formed and non-vacuous.

Every `tests/spec/invariants/I-*.json` file MUST:
1. Pass Pydantic schema validation and byte-for-byte RFC citation checks.
2. Reference a registered predicate in `INVARIANT_REGISTRY` (and every
   registered predicate must be referenced by at least one invariant).
3. Pass every `positive_example` (0 violations) and fail every `negative_example`
   (>= 1 violation), honoring any per-example `policy_modes` overrides, so no
   predicate can silently become vacuous.
"""

from __future__ import annotations

import itertools
import sys
import types
from dataclasses import fields
from enum import StrEnum
from typing import Any
from unittest.mock import patch

import pytest

from ..invariant_registry import (
    INVARIANT_REGISTRY,
    _merge_module_predicates,
    evaluate_invariant,
    is_strong_etag,
    is_valid_uri,
    is_weak_etag,
)
from ..invariant_schema import InvariantExample, SpecInvariant, load_all_invariants
from ..observation_schemas import CHECK_OBSERVATION_SCHEMAS
from ..oracle_policy import (
    ICALDAV_SERVER_POLICY,
    SERVER_POLICY_PROFILES,
    NonStandardFilterSupportMode,
    PolicyConfig,
    PutEtagMode,
    SyncLevelMissingMode,
    parse_policy_mode_overrides,
    parse_policy_modes_csv,
    policy_from_modes,
    resolve_policy_profile,
    single_axis_policies,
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
    missing_schemas = set(INVARIANT_REGISTRY) - set(CHECK_OBSERVATION_SCHEMAS)
    assert (
        missing_schemas == set()
    ), f"Predicates missing from CHECK_OBSERVATION_SCHEMAS: {missing_schemas}"
    extra_schemas = set(CHECK_OBSERVATION_SCHEMAS) - set(INVARIANT_REGISTRY)
    assert (
        extra_schemas == set()
    ), f"Stale schemas in CHECK_OBSERVATION_SCHEMAS: {extra_schemas}"


def test_dynamic_predicate_discovery_rejects_duplicate_check_name() -> None:
    """Duplicate check keys across predicate modules fail loudly during registration."""
    fake_name = "tests.spec.predicates._dup_canary"
    fake_module = types.ModuleType(fake_name)
    fake_module.__dict__["DUP_PREDICATES"] = {"dup_check": lambda _ex, _pol: []}
    existing: dict[str, Any] = {"dup_check": lambda _ex, _pol: []}
    with (
        patch.dict(sys.modules, {fake_name: fake_module}),
        pytest.raises(ValueError, match="Duplicate predicate check 'dup_check'"),
    ):
        _merge_module_predicates(existing, "_dup_canary")


def test_all_policy_config_modes_exercised_by_json_examples() -> None:
    """Every enum option of every `PolicyConfig` `StrEnum` mode MUST be exercised by JSON examples."""
    invs_by_mode: dict[str, list[SpecInvariant]] = {}
    for inv in ALL_INVARIANTS:
        modes_used = {
            mode
            for ex in (*inv.positive_examples, *inv.negative_examples)
            for mode in ex.policy_modes
        }
        for mode in modes_used:
            invs_by_mode.setdefault(mode, []).append(inv)

    uncovered: list[str] = []
    for field in fields(PolicyConfig):
        if not isinstance(field.default, StrEnum):
            continue
        enum_cls = type(field.default)
        exercised: set[StrEnum] = set()
        for inv in invs_by_mode.get(field.name, []):
            for ex in (*inv.positive_examples, *inv.negative_examples):
                policy = policy_from_modes(ex.policy_modes)
                exercised.add(getattr(policy, field.name))
        uncovered.extend(
            f"{field.name}={option.value}"
            for option in enum_cls
            if option not in exercised
        )
    assert not uncovered, f"Uncovered policy mode options: {uncovered}"


def _indistinguishable_mode_pairs(
    mode_name: str,
    options: list[StrEnum],
    invs: list[SpecInvariant],
) -> list[str]:
    """Return `mode:a vs b` labels for option pairs with identical verdicts on all examples."""
    distinguished_pairs: set[tuple[StrEnum, StrEnum]] = set()
    for inv in invs:
        for ex in (*inv.positive_examples, *inv.negative_examples):
            base_modes = dict(ex.policy_modes)
            verdicts = {
                opt: len(
                    evaluate_invariant(
                        inv.check,
                        ex,
                        policy=policy_from_modes({**base_modes, mode_name: opt.value}),
                    )
                )
                == 0
                for opt in options
            }
            for opt_a, opt_b in itertools.combinations(options, 2):
                if verdicts[opt_a] != verdicts[opt_b]:
                    distinguished_pairs.add((opt_a, opt_b))
    return [
        f"{mode_name}:{opt_a.value} vs {opt_b.value}"
        for opt_a, opt_b in itertools.combinations(options, 2)
        if (opt_a, opt_b) not in distinguished_pairs
    ]


def test_all_policy_config_options_affect_some_example_verdict() -> None:
    """Every `PolicyConfig` `StrEnum` option pair MUST produce distinct verdicts on some example.

    Proves no policy mode option is a silent no-op that merely appears in JSON metadata.
    """
    invs_by_mode: dict[str, list[SpecInvariant]] = {}
    for inv in ALL_INVARIANTS:
        modes_used = {
            mode
            for ex in (*inv.positive_examples, *inv.negative_examples)
            for mode in ex.policy_modes
        }
        for mode in modes_used:
            invs_by_mode.setdefault(mode, []).append(inv)

    ineffective: list[str] = []
    for field in fields(PolicyConfig):
        if not isinstance(field.default, StrEnum):
            continue
        ineffective.extend(
            _indistinguishable_mode_pairs(
                field.name,
                list(type(field.default)),
                invs_by_mode.get(field.name, []),
            )
        )
    assert not ineffective, f"Indistinguishable policy mode option pairs: {ineffective}"


@pytest.mark.parametrize(
    "base",
    [
        pytest.param(ICALDAV_SERVER_POLICY, id="default-base"),
        pytest.param(
            PolicyConfig(put_etag_mode=PutEtagMode.OMIT_ALLOWED), id="custom-base"
        ),
    ],
)
def test_single_axis_policies_cover_every_mode_option(base: PolicyConfig) -> None:
    """`single_axis_policies` yields `base` plus one single-field flip per non-base option."""
    str_enum_fields = [
        f for f in fields(PolicyConfig) if isinstance(f.default, StrEnum)
    ]
    expected_count = 1 + sum(len(type(f.default)) - 1 for f in str_enum_fields)

    policies = single_axis_policies(base)
    assert policies[0] == base
    assert len(policies) == expected_count
    for variant in policies[1:]:
        diffs = [
            f.name
            for f in fields(PolicyConfig)
            if getattr(variant, f.name) != getattr(base, f.name)
        ]
        assert len(diffs) == 1
    for field in str_enum_fields:
        enum_cls = type(field.default)
        seen = {getattr(policy, field.name) for policy in policies}
        assert seen == set(enum_cls)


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
    policy = (
        policy_from_modes(example.policy_modes)
        if example.policy_modes
        else ICALDAV_SERVER_POLICY
    )
    violations = evaluate_invariant(inv.check, example, policy=policy)
    if violations:
        raise AssertionError(
            f"{inv.id} positive example {example.name!r} failed: {violations}"
        )


@pytest.mark.parametrize(("inv", "example"), _negative_params())
def test_invariant_negative_examples_fail(
    inv: SpecInvariant, example: InvariantExample
) -> None:
    """Every negative example MUST violate its invariant (canary against vacuity)."""
    policy = (
        policy_from_modes(example.policy_modes)
        if example.policy_modes
        else ICALDAV_SERVER_POLICY
    )
    violations = evaluate_invariant(inv.check, example, policy=policy)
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


def test_precond_003_rejects_mixed_bytes_and_str_bodies() -> None:
    """I-PRECOND-003 rejects mismatched Python `bytes` vs `str` body types."""
    mixed_types = InvariantExample(
        name="bytes-vs-str",
        operation={"request_body": b"ICS"},
        response={"status": 201, "put_etag": '"e1"'},
        after={"body": "ICS", "etag": '"e1"'},
    )
    assert evaluate_invariant(
        "precond_put_etag_octet_equality", mixed_types, policy=ICALDAV_SERVER_POLICY
    )


def test_policy_from_modes_rejects_unknown_mode_or_option() -> None:
    """Unknown policy mode names or option values raise ValueError loudly."""
    with pytest.raises(ValueError, match="Unknown policy mode"):
        policy_from_modes({"nonexistent_mode": "X"})
    with pytest.raises(ValueError, match="Invalid option"):
        policy_from_modes({"put_etag_mode": "BOGUS"})


def test_policy_from_modes_layers_on_base_without_mutating() -> None:
    """Mode overrides apply on top of `base` and return `base` when empty."""
    base = SERVER_POLICY_PROFILES["radicale"]
    assert policy_from_modes(None, base=base) == base
    assert policy_from_modes({}, base=base) == base
    overridden = policy_from_modes({"put_etag_mode": "OMIT_ALLOWED"}, base=base)
    assert overridden.put_etag_mode == PutEtagMode.OMIT_ALLOWED
    assert overridden.sync_level_missing_mode == base.sync_level_missing_mode
    assert base.put_etag_mode == PutEtagMode.RETURN_STRONG


def test_resolve_policy_profile_and_overrides() -> None:
    """Named profiles resolve cleanly, accept overrides, and reject unknown names."""
    assert resolve_policy_profile() == ICALDAV_SERVER_POLICY
    assert resolve_policy_profile("icaldav") == ICALDAV_SERVER_POLICY
    assert resolve_policy_profile("radicale") == PolicyConfig(
        sync_level_missing_mode=SyncLevelMissingMode.APPENDIX_A_FALLBACK,
        non_standard_filter_support_mode=NonStandardFilterSupportMode.EVALUATE,
    )
    overridden = resolve_policy_profile(
        "radicale",
        {"sync_level_missing_mode": "STRICT_REQUIRED"},
    )
    assert overridden.sync_level_missing_mode == SyncLevelMissingMode.STRICT_REQUIRED
    assert (
        overridden.non_standard_filter_support_mode
        == NonStandardFilterSupportMode.EVALUATE
    )
    with pytest.raises(ValueError, match="Unknown server policy profile"):
        resolve_policy_profile("unknown-server")
    with pytest.raises(ValueError, match="Unknown server policy profile"):
        resolve_policy_profile("")


def test_parse_policy_mode_overrides_valid_and_invalid() -> None:
    """`MODE=OPTION` parser strips whitespace and rejects malformed, comma, or duplicate entries."""
    assert parse_policy_mode_overrides(
        [
            " sync_level_missing_mode = APPENDIX_A_FALLBACK ",
            "put_etag_mode=OMIT_ALLOWED",
        ]
    ) == {
        "sync_level_missing_mode": "APPENDIX_A_FALLBACK",
        "put_etag_mode": "OMIT_ALLOWED",
    }
    with pytest.raises(ValueError, match="one 'MODE=OPTION' per item"):
        parse_policy_mode_overrides(["a=X,b=Y"])
    with pytest.raises(ValueError, match="expected 'MODE=OPTION'"):
        parse_policy_mode_overrides(["missing_equals"])
    with pytest.raises(ValueError, match="expected non-empty 'MODE=OPTION'"):
        parse_policy_mode_overrides(["=VALUE"])
    with pytest.raises(ValueError, match="expected non-empty 'MODE=OPTION'"):
        parse_policy_mode_overrides(["mode="])
    with pytest.raises(ValueError, match="Duplicate policy mode override"):
        parse_policy_mode_overrides(
            ["put_etag_mode=OMIT_ALLOWED", "put_etag_mode=RETURN_STRONG"]
        )


def test_parse_policy_modes_csv_rejects_empty_segments() -> None:
    """CSV env var parser parses valid entries and rejects empty segments."""
    assert parse_policy_modes_csv(
        "sync_level_missing_mode=APPENDIX_A_FALLBACK,put_etag_mode=OMIT_ALLOWED"
    ) == {
        "sync_level_missing_mode": "APPENDIX_A_FALLBACK",
        "put_etag_mode": "OMIT_ALLOWED",
    }
    for raw in (",,,", "put_etag_mode=OMIT_ALLOWED,", ",put_etag_mode=OMIT_ALLOWED"):
        with pytest.raises(ValueError, match="expected 'MODE=OPTION'"):
            parse_policy_modes_csv(raw)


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
