"""Strict observation payload schemas for XML invariants (`I-XML-001`, `I-XML-002`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _Xml001Op(TypedDict, total=False):
    expected_error_tag: str
    kind: Literal[
        "bad_namespace_child",
        "namespace_not_confused",
        "precondition_error",
        "spoofed_report_root",
    ]


@with_config(STRICT_CONFIG)
class _Xml001Resp(TypedDict, total=False):
    error_tag: str | None
    leaked_tags: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _Xml002Op(TypedDict, total=False):
    expected_statuses: list[int]
    kind: Literal[
        "foreign_extension_ignored",
        "non_xml_whitespace_or_text_rejected",
        "reserved_ns_child_rejected",
        "valid_order_and_empty_prop_accepted",
    ]


@with_config(STRICT_CONFIG)
class _Xml002Resp(TypedDict, total=False):
    body_matches_expected: bool
    status: int


SCHEMAS: dict[str, CheckObservationSchema] = {
    "xml_namespace_and_error_format": schema(operation=_Xml001Op, response=_Xml001Resp),
    "xml_grammar_and_extensibility": schema(operation=_Xml002Op, response=_Xml002Resp),
}
