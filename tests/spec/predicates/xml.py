"""Clean-room XML namespace, error format, extensibility, and content predicates (`I-XML-001`–`I-XML-003`)."""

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


_XML_002_ALLOWED_MESSAGES: dict[str, str] = {
    "foreign_extension_ignored": "RFC 4918 §17: foreign-namespace extension must be ignored",
    "valid_order_and_empty_prop_accepted": "RFC 4918 §17: valid child ordering or empty DAV:prop must succeed",
}
_XML_003_400_MESSAGES: dict[str, str] = {
    "non_xml_whitespace_or_text_rejected": "RFC 4918 §14.18 / XML 1.0 S: non-XML whitespace or text in element-only container must return 400",
    "pcdata_child_element_rejected": "RFC 4918 §17: child element inside #PCDATA element must return 400",
}


def _check_xml_extensibility_and_ordering(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-XML-002: RFC 4918 §17 extensibility, reserved-namespace enforcement, and element ordering."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    status = resp.get("status")
    if isinstance(kind, str) and kind in _XML_002_ALLOWED_MESSAGES:
        allowed = op["expected_statuses"]
        violations: list[str] = []
        if status not in allowed:
            violations.append(
                f"{_XML_002_ALLOWED_MESSAGES[kind]} ({allowed}), got {status!r}"
            )
        if resp.get("body_matches_expected") is not True:
            violations.append(
                f"{_XML_002_ALLOWED_MESSAGES[kind]}: response body did not match expected semantics"
            )
        return violations
    if kind == "reserved_ns_child_rejected":
        if status != 400:
            return [
                f"RFC 4918 §17 / RFC 4791 §1.2: unexpected reserved-namespace child must return 400, got {status!r}"
            ]
        return []
    raise ValueError(f"Unknown I-XML-002 operation kind: {kind!r}")


def _check_xml_element_only_and_pcdata_content(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-XML-003: RFC 4918 §14.18 element-only whitespace and §17 #PCDATA content rules."""
    op = ex.operation or {}
    resp = ex.response or {}
    kind = op.get("kind")
    if isinstance(kind, str) and kind in _XML_003_400_MESSAGES:
        if resp.get("status") != 400:
            return [f"{_XML_003_400_MESSAGES[kind]}, got {resp.get('status')!r}"]
        return []
    raise ValueError(f"Unknown I-XML-003 operation kind: {kind!r}")


XML_PREDICATES: dict[str, InvariantPredicate] = {
    "xml_namespace_and_error_format": _check_xml_namespace_and_error_format,
    "xml_extensibility_and_ordering": _check_xml_extensibility_and_ordering,
    "xml_element_only_and_pcdata_content": _check_xml_element_only_and_pcdata_content,
}
