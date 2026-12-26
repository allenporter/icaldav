"""Executable clean-room invariant predicate registry facade for `tests/spec/`."""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

from . import predicates
from .invariant_schema import InvariantExample
from .observation_schemas import validate_observation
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
    "get_live_evaluated_op_kinds",
    "is_strong_etag",
    "is_valid_uri",
    "is_weak_etag",
    "record_live_op_kinds",
    "reset_live_evaluated_op_kinds",
]

_active_op_kind_sink: set[tuple[str, str]] | None = None
_session_live_op_kinds: set[tuple[str, str]] = set()


@contextmanager
def record_live_op_kinds(
    sink: set[tuple[str, str]] | None = None,
) -> Generator[None]:
    """Record `(check_name, operation['kind'])` pairs evaluated within this context."""
    global _active_op_kind_sink
    previous = _active_op_kind_sink
    _active_op_kind_sink = _session_live_op_kinds if sink is None else sink
    try:
        yield
    finally:
        _active_op_kind_sink = previous


def get_live_evaluated_op_kinds() -> frozenset[tuple[str, str]]:
    """Return all `(check_name, operation['kind'])` pairs recorded during live tests."""
    return frozenset(_session_live_op_kinds)


def reset_live_evaluated_op_kinds() -> None:
    """Clear recorded live `(check_name, operation['kind'])` pairs."""
    _session_live_op_kinds.clear()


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
    validate_observation(
        check_name,
        before=example.before,
        operation=example.operation,
        response=example.response,
        after=example.after,
    )
    violations = predicate(example, policy)
    if _active_op_kind_sink is not None and isinstance(example.operation, dict):
        kind = example.operation.get("kind")
        if kind:
            _active_op_kind_sink.add((check_name, str(kind)))
    return violations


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
