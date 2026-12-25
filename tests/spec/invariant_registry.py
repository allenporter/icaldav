"""Executable clean-room invariant predicate registry facade for `tests/spec/`."""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any

from . import predicates
from .invariant_schema import InvariantExample
from .oracle_policy import PolicyConfig
from .predicates import (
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


def _merge_module_predicates(
    registry: dict[str, InvariantPredicate],
    module_name: str,
) -> None:
    module = importlib.import_module(f"{predicates.__name__}.{module_name}")
    for attr_name in sorted(vars(module)):
        if attr_name.startswith("_") or not attr_name.endswith("_PREDICATES"):
            continue
        value = vars(module)[attr_name]
        if not isinstance(value, dict):
            continue
        for check_name, predicate in value.items():
            if check_name in registry:
                raise ValueError(
                    f"Duplicate predicate check {check_name!r} in {module_name}.{attr_name}"
                )
            registry[check_name] = predicate


def _load_predicate_registry() -> dict[str, InvariantPredicate]:
    """Discover and merge all `*_PREDICATES` dicts under `tests/spec/predicates/`."""
    registry: dict[str, InvariantPredicate] = {}
    for module_info in sorted(
        pkgutil.iter_modules(predicates.__path__), key=lambda info: info.name
    ):
        if (
            module_info.ispkg
            or module_info.name.startswith("_")
            or module_info.name == "common"
        ):
            continue
        _merge_module_predicates(registry, module_info.name)
    return registry


INVARIANT_REGISTRY: dict[str, InvariantPredicate] = _load_predicate_registry()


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
