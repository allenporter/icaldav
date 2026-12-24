"""Executable clean-room invariant predicate registry facade for `tests/spec/`."""

from __future__ import annotations

from typing import Any

from .invariant_schema import InvariantExample
from .oracle_policy import PolicyConfig
from .predicates import (
    ACL_PREDICATES,
    CALPROP_PREDICATES,
    COPYMOVE_PREDICATES,
    DISCOVERY_PREDICATES,
    FREEBUSY_PREDICATES,
    LOCK_ENFORCEMENT_PREDICATES,
    LOCK_PREDICATES,
    MKCOL_PREDICATES,
    PRECOND_PREDICATES,
    PROPFIND_PREDICATES,
    PROPPATCH_PREDICATES,
    QUERY_PREDICATES,
    SYNC_PREDICATES,
    InvariantPredicate,
    is_strong_etag,
    is_valid_uri,
    is_weak_etag,
)

__all__ = [
    "INVARIANT_REGISTRY",
    "InvariantPredicate",
    "evaluate_invariant",
    "evaluate_raw",
    "is_strong_etag",
    "is_valid_uri",
    "is_weak_etag",
]

INVARIANT_REGISTRY: dict[str, InvariantPredicate] = {
    **PRECOND_PREDICATES,
    **SYNC_PREDICATES,
    **QUERY_PREDICATES,
    **PROPPATCH_PREDICATES,
    **COPYMOVE_PREDICATES,
    **ACL_PREDICATES,
    **LOCK_PREDICATES,
    **LOCK_ENFORCEMENT_PREDICATES,
    **MKCOL_PREDICATES,
    **DISCOVERY_PREDICATES,
    **FREEBUSY_PREDICATES,
    **PROPFIND_PREDICATES,
    **CALPROP_PREDICATES,
}


def evaluate_invariant(
    check_name: str,
    example: InvariantExample,
    *,
    policy: PolicyConfig,
) -> list[str]:
    """Run a registered invariant predicate and return any violation messages."""
    predicate = INVARIANT_REGISTRY.get(check_name)
    if predicate is None:
        raise KeyError(f"Unknown invariant check: {check_name!r}")
    return predicate(example, policy)


def evaluate_raw(
    check_name: str,
    *,
    policy: PolicyConfig,
    before: dict[str, Any] | None = None,
    operation: dict[str, Any] | None = None,
    response: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
) -> list[str]:
    """Convenience helper to evaluate a registered invariant on live observations."""
    ex = InvariantExample(
        name=check_name,
        before=before,
        operation=operation,
        response=response,
        after=after,
    )
    return evaluate_invariant(check_name, ex, policy=policy)
