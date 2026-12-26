"""Clean-room XML namespace and precondition error format predicates (`I-XML-001`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import PolicyConfig
from .common import InvariantPredicate

_DAV_SUPPORTED_REPORT = "{DAV:}supported-report"


def _check_spoofed_report_root(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 403:
        violations.append(
            f"RFC 4791 §1.2: spoofed REPORT namespace must return 403, got {resp.get('status')!r}"
        )
    if resp.get("error_tag") != _DAV_SUPPORTED_REPORT:
        violations.append(
            f"RFC 4791 §1.3: spoofed REPORT namespace must emit {_DAV_SUPPORTED_REPORT!r}, got {resp.get('error_tag')!r}"
        )
    return violations


def _check_namespace_not_confused(resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §1.2: foreign-namespace element test expected 207, got {resp.get('status')!r}"
        )
    if resp.get("leaked_tags"):
        violations.append(
            f"RFC 4791 §1.2: foreign/wrong-namespace element collided with {resp.get('leaked_tags')!r}"
        )
    return violations


def _check_precondition_error(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    expected = op["expected_error_tag"]
    violations: list[str] = []
    if resp.get("status") not in (403, 409):
        violations.append(
            f"RFC 4791 §1.3: precondition error must return 403 or 409, got {resp.get('status')!r}"
        )
    if resp.get("error_tag") != expected:
        violations.append(
            f"RFC 4791 §1.3: expected DAV:error child {expected!r}, got {resp.get('error_tag')!r}"
        )
    return violations


def _check_xml_namespace_and_error_format(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-XML-001: RFC 4791 §1.2 namespace isolation and §1.3 <DAV:error> precondition format."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if kind == "spoofed_report_root":
        return _check_spoofed_report_root(resp)
    if kind == "bad_namespace_child":
        if resp.get("status") != 400:
            return [
                f"RFC 4791 §1.2: unqualified or wrong-namespace child XML must return 400, got {resp.get('status')!r}"
            ]
        return []
    if kind == "namespace_not_confused":
        return _check_namespace_not_confused(resp)
    if kind == "precondition_error":
        return _check_precondition_error(op, resp)
    raise ValueError(f"Unknown I-XML-001 operation kind: {kind!r}")


XML_PREDICATES: dict[str, InvariantPredicate] = {
    "xml_namespace_and_error_format": _check_xml_namespace_and_error_format,
}
