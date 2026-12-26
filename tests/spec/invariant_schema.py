"""Pydantic schema and loader for first-class CalDAV/WebDAV specification invariants.

Each invariant (`tests/spec/invariants/I-*.json`) states a clean-room protocol
property, cites verbatim mirrored RFC text verified by `verify_citation`, names
an executable predicate (`check`), and carries positive examples (MUST pass) and
negative examples (MUST fail) so no predicate can be vacuous.
"""

from __future__ import annotations

import json
import pathlib
import re
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .observation_schemas import CHECK_OBSERVATION_SCHEMAS, validate_observation
from .oracle_policy import policy_from_modes
from .schema import (
    SPEC_DIR,
    AuthorityLevel,
    RfcCitation,
    check_no_implementation_terms,
    verify_citation,
)

INVARIANTS_DIR = SPEC_DIR / "invariants"

_INVARIANT_ID_RE = re.compile(r"^I-[A-Z]+-\d{3}\Z")


def _require_non_empty(value: str, field_name: str) -> str:
    if not value.strip():
        raise ValueError(f"{field_name} must be non-empty")
    return value


class InvariantScope(StrEnum):
    """What an invariant predicate is evaluated over."""

    RESOURCE = "RESOURCE"
    COLLECTION = "COLLECTION"
    TRANSITION = "TRANSITION"


class InvariantExample(BaseModel):
    """Minimal input that MUST pass (positive) or MUST fail (negative) an invariant."""

    model_config = ConfigDict(extra="forbid")

    name: str
    description: str = ""
    policy_modes: dict[str, str] = Field(default_factory=dict)
    before: dict[str, Any] | None = None
    operation: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    after: dict[str, Any] | None = None

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        return _require_non_empty(value, "name")

    @field_validator("policy_modes")
    @classmethod
    def _validate_policy_modes(cls, value: dict[str, str]) -> dict[str, str]:
        if value:
            policy_from_modes(value)
        return value


class SpecInvariant(BaseModel):
    """Clean-room, machine-checkable CalDAV/WebDAV specification invariant."""

    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    scope: InvariantScope
    authority: AuthorityLevel
    citations: list[RfcCitation] = Field(default_factory=list)
    statement: str
    rationale: str
    check: str
    positive_examples: list[InvariantExample]
    negative_examples: list[InvariantExample]
    audit_notes: list[str] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _INVARIANT_ID_RE.fullmatch(value):
            raise ValueError(
                f"Invariant id {value!r} must match I-<GROUP>-<NNN> (e.g. I-PRECOND-001)"
            )
        return value

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        _require_non_empty(value, "title")
        return check_no_implementation_terms(value, "title")

    @field_validator("statement")
    @classmethod
    def _validate_statement(cls, value: str) -> str:
        _require_non_empty(value, "statement")
        return check_no_implementation_terms(value, "statement")

    @field_validator("rationale")
    @classmethod
    def _validate_rationale(cls, value: str) -> str:
        _require_non_empty(value, "rationale")
        return check_no_implementation_terms(value, "rationale")

    @field_validator("check")
    @classmethod
    def _validate_check(cls, value: str) -> str:
        return _require_non_empty(value, "check")

    @field_validator("audit_notes")
    @classmethod
    def _validate_audit_notes(cls, value: list[str]) -> list[str]:
        for idx, note in enumerate(value):
            check_no_implementation_terms(note, f"audit_notes[{idx}]")
        return value

    @model_validator(mode="after")
    def _validate_examples_and_citations(self) -> SpecInvariant:
        if not self.positive_examples:
            raise ValueError(f"{self.id}: must include at least one positive example")
        if not self.negative_examples:
            raise ValueError(f"{self.id}: must include at least one negative example")
        if self.authority != AuthorityLevel.POLICY and not self.citations:
            raise ValueError(
                f"{self.id}: normative ({self.authority}) invariant must include "
                "at least one RFC citation"
            )
        for citation in self.citations:
            verify_citation(citation)
        if self.check in CHECK_OBSERVATION_SCHEMAS:
            for ex in (*self.positive_examples, *self.negative_examples):
                validate_observation(
                    self.check,
                    before=ex.before,
                    operation=ex.operation,
                    response=ex.response,
                    after=ex.after,
                )
        return self


def load_all_invariants(
    invariants_dir: pathlib.Path = INVARIANTS_DIR,
) -> list[SpecInvariant]:
    """Load and validate all `I-*.json` files in `invariants_dir`.

    Enforces unique IDs and matching filenames (`<id>.json`).
    """
    if not invariants_dir.is_dir():
        return []
    invariants: list[SpecInvariant] = []
    seen_ids: set[str] = set()
    for path in sorted(invariants_dir.glob("I-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        inv = SpecInvariant.model_validate(data)
        if path.stem != inv.id:
            raise ValueError(
                f"Invariant filename {path.name!r} does not match id {inv.id!r}"
            )
        if inv.id in seen_ids:
            raise ValueError(f"Duplicate invariant id: {inv.id!r}")
        seen_ids.add(inv.id)
        invariants.append(inv)
    return invariants
