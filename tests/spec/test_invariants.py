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

from dataclasses import fields
from enum import StrEnum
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
from .oracle_policy import ICALDAV_SERVER_POLICY, PolicyConfig, policy_from_modes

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


def test_all_policy_config_modes_exercised_by_json_examples() -> None:
    """Every StrEnum policy mode in PolicyConfig MUST be covered by at least one JSON example."""
    all_modes = {f.name for f in fields(PolicyConfig) if isinstance(f.default, StrEnum)}
    covered_modes = {
        mode
        for inv in ALL_INVARIANTS
        for ex in (*inv.positive_examples, *inv.negative_examples)
        for mode in ex.policy_modes
    }
    uncovered = sorted(all_modes - covered_modes)
    assert not uncovered, (
        f"PolicyConfig modes missing JSON canary coverage: {uncovered}"
    )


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
