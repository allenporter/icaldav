"""Strict per-check observation payload schemas for `tests/spec/`.

Every registered predicate check maps to four Pydantic-validated `TypedDict`s
(`before`, `operation`, `response`, `after`) configured with `extra="forbid"` and
`strict=True`. Misspelled keys, cross-check keys, coerced types, and unexpected
explicit `None` values fail loudly at both invariant load time and evaluation
time while leaving predicate inputs as plain dicts.
"""

from __future__ import annotations

import importlib
import pkgutil
from typing import Any

from .common import CheckObservationSchema

__all__ = [
    "CHECK_OBSERVATION_SCHEMAS",
    "CheckObservationSchema",
    "validate_observation",
]


def _merge_module_schemas(
    registry: dict[str, CheckObservationSchema],
    module_name: str,
) -> None:
    module = importlib.import_module(f"{__name__}.{module_name}")
    schemas = getattr(module, "SCHEMAS", None)
    if not isinstance(schemas, dict):
        return
    for check_name, schema in schemas.items():
        if check_name in registry:
            raise ValueError(
                f"Duplicate observation schema {check_name!r} in {module_name}"
            )
        registry[check_name] = schema


def _load_schema_registry() -> dict[str, CheckObservationSchema]:
    """Discover and merge all `SCHEMAS` dicts under `tests/spec/observation_schemas/`."""
    registry: dict[str, CheckObservationSchema] = {}
    for module_info in sorted(
        pkgutil.iter_modules(__path__), key=lambda info: info.name
    ):
        if (
            module_info.ispkg
            or module_info.name.startswith("_")
            or module_info.name == "common"
        ):
            continue
        _merge_module_schemas(registry, module_info.name)
    return registry


CHECK_OBSERVATION_SCHEMAS: dict[str, CheckObservationSchema] = _load_schema_registry()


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
