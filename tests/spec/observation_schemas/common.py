"""Shared strict Pydantic primitives and cross-group payload shapes."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypedDict

from pydantic import ConfigDict, TypeAdapter, with_config

STRICT_CONFIG = ConfigDict(extra="forbid", strict=True)


@with_config(STRICT_CONFIG)
class EmptyPayload(TypedDict):
    pass


@with_config(STRICT_CONFIG)
class BodyStatusPayload(TypedDict, total=False):
    body: str | bytes
    status: int


@with_config(STRICT_CONFIG)
class StatusOnlyResp(TypedDict, total=False):
    status: int


@with_config(STRICT_CONFIG)
class MatchedReportsResp(TypedDict, total=False):
    body: str | bytes
    matched_hrefs: list[str]
    status: int
    supported_reports: list[str]


@with_config(STRICT_CONFIG)
class UnchangedAfter(TypedDict, total=False):
    unchanged: bool


class AclAcePayload(TypedDict, total=False):
    principal: str
    invert: bool
    action: str
    privileges: list[str]


@dataclass(frozen=True)
class CheckObservationSchema:
    """Compiled strict Pydantic adapters for one predicate check's four payload slots."""

    before: TypeAdapter[Any]
    operation: TypeAdapter[Any]
    response: TypeAdapter[Any]
    after: TypeAdapter[Any]


_EMPTY_ADAPTER: TypeAdapter[Any] = TypeAdapter(EmptyPayload)


def schema(
    *,
    before: Any = None,
    operation: Any = None,
    response: Any = None,
    after: Any = None,
) -> CheckObservationSchema:
    """Build a compiled four-slot `CheckObservationSchema`."""
    return CheckObservationSchema(
        before=TypeAdapter(before) if before is not None else _EMPTY_ADAPTER,
        operation=TypeAdapter(operation) if operation is not None else _EMPTY_ADAPTER,
        response=TypeAdapter(response) if response is not None else _EMPTY_ADAPTER,
        after=TypeAdapter(after) if after is not None else _EMPTY_ADAPTER,
    )
