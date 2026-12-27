"""Clean-room CalDAV calendar collection property predicates (`I-CALPROP-001` .. `I-CALPROP-005`)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CalendarDescriptionProtectionMode,
    CalPropAllpropMode,
    PolicyConfig,
)
from .common import InvariantPredicate

_CANNOT_MODIFY_PROTECTED = "{DAV:}cannot-modify-protected-property"
_VALID_CALENDAR_DATA = "{urn:ietf:params:xml:ns:caldav}valid-calendar-data"
_WRITE_METHODS = frozenset({"PUT", "COPY", "MOVE"})


def _check_description_value(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.1: calendar-description propstat must be 200, got {resp.get('prop_status')!r}"
        )
        return violations
    if resp.get("has_child_elements"):
        violations.append(
            "RFC 4791 §5.2.1: CALDAV:calendar-description must be #PCDATA-only"
        )
    if resp.get("text") != op["expected_text"]:
        violations.append(
            f"RFC 4791 §5.2.1: calendar-description text {resp.get('text')!r} != {op['expected_text']!r}"
        )
    if (
        op.get("expected_xml_lang") is not None
        and resp.get("xml_lang") != op["expected_xml_lang"]
    ):
        violations.append(
            f"RFC 4791 §5.2.1: xml:lang {resp.get('xml_lang')!r} != expected {op['expected_xml_lang']!r}"
        )
    return violations


def _check_description_roundtrip(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    if not op.get("removed") and "expected_text" not in op:
        raise ValueError("Test specification missing required 'expected_text'")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.1: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if op.get("removed"):
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 4791 §5.2.1: removed calendar-description must be 404, got {resp.get('prop_status')!r}"
            )
        return violations
    violations.extend(_check_description_value(op, resp))
    return violations


def _check_description_proppatch(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    if op.get("action") not in ("set", "remove"):
        raise ValueError(f"Unknown description_proppatch action: {op.get('action')!r}")
    if resp.get("status") != 207:
        return [
            f"RFC 4791 §5.2.1: PROPPATCH must return 207 Multi-Status, got {resp.get('status')!r}"
        ]
    prop_status = resp.get("prop_status")
    if prop_status == 200:
        return []
    if (
        policy.calendar_description_protection_mode
        == CalendarDescriptionProtectionMode.MAY_BE_PROTECTED
    ):
        errors = resp.get("error_conditions") or []
        if prop_status == 403 and _CANNOT_MODIFY_PROTECTED in errors:
            return []
        return [
            f"RFC 4791 §5.2.1 (MAY_BE_PROTECTED): rejected PROPPATCH must be 403 with "
            f"{_CANNOT_MODIFY_PROTECTED}, got status={prop_status!r}, errors={errors!r}"
        ]
    return [
        f"RFC 4791 §5.2.1 (WRITABLE): calendar-description PROPPATCH must return 200, got {prop_status!r}"
    ]


def _check_timezone_write_valid(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    status = resp.get("status")
    if status not in (201, 207):
        violations.append(
            f"RFC 4791 §5.2.2: valid calendar-timezone write must return 201 or 207, got {status!r}"
        )
    if status == 207 and resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.2: valid calendar-timezone PROPPATCH propstat must be 200, got {resp.get('prop_status')!r}"
        )
    if "expected_tzid" in op:
        if resp.get("returned_tzid") != op["expected_tzid"]:
            violations.append(
                f"RFC 4791 §5.2.2: returned VTIMEZONE TZID {resp.get('returned_tzid')!r} != {op['expected_tzid']!r}"
            )
        if resp.get("vtimezone_count") != 1:
            violations.append(
                f"RFC 4791 §5.2.2: calendar-timezone must contain exactly 1 VTIMEZONE, got {resp.get('vtimezone_count')!r}"
            )
    return violations


def _check_timezone_write(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    if not isinstance(op.get("valid"), bool):
        raise ValueError("Test specification missing boolean 'valid'")
    if op["valid"]:
        return _check_timezone_write_valid(op, resp)
    violations: list[str] = []
    status = resp.get("status")
    effective_status = resp.get("prop_status") if status == 207 else status
    if effective_status not in policy.caldav_precondition_statuses:
        violations.append(
            f"RFC 4791 §5.2.10: invalid calendar-timezone must fail with "
            f"{sorted(policy.caldav_precondition_statuses)!r}, got status={status!r}, prop_status={resp.get('prop_status')!r}"
        )
    errors = resp.get("error_conditions") or []
    if _VALID_CALENDAR_DATA not in errors:
        violations.append(
            f"RFC 4791 §5.2.10: invalid calendar-timezone must report {_VALID_CALENDAR_DATA}, got {errors!r}"
        )
    if after.get("persisted") is True:
        violations.append(
            "RFC 4791 §5.2.10: invalid calendar-timezone must not be persisted"
        )
    return violations


def _check_matched_hrefs(
    matched: list[Any], expected_in: list[Any], expected_out: list[Any]
) -> list[str]:
    matched_set = set(matched)
    violations = [
        f"RFC 4791 §5.2.2: expected {href!r} to match under calendar-timezone, got {matched!r}"
        for href in expected_in
        if href not in matched_set
    ]
    violations.extend(
        f"RFC 4791 §5.2.2: expected {href!r} to be excluded under calendar-timezone, got {matched!r}"
        for href in expected_out
        if href in matched_set
    )
    return violations


def _check_timezone_query_resolution(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    expected_in = op.get("expected_matched_hrefs")
    expected_out = op.get("expected_excluded_hrefs")
    if not isinstance(expected_in, list) or not isinstance(expected_out, list):
        raise ValueError(
            "Test specification must provide list 'expected_matched_hrefs' and 'expected_excluded_hrefs'"
        )
    if not expected_in and not expected_out:
        raise ValueError(
            "Test specification must specify at least one expected matched or excluded href"
        )
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.2: calendar-query REPORT must return 207, got {resp.get('status')!r}"
        )
    matched = resp.get("matched_hrefs")
    if not isinstance(matched, list):
        violations.append(f"Response missing list 'matched_hrefs', got {matched!r}")
        return violations
    violations.extend(_check_matched_hrefs(matched, expected_in, expected_out))
    return violations


def _check_allprop_exclusion(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    bare = op.get("bare_allprop")
    calprops = op.get("calprops")
    if not isinstance(bare, bool) or not isinstance(calprops, list) or not calprops:
        raise ValueError(
            "Test specification must provide boolean 'bare_allprop' and non-empty 'calprops'"
        )
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    returned = resp.get("returned_200_tags")
    if not isinstance(returned, list):
        violations.append(
            f"Response missing list 'returned_200_tags', got {returned!r}"
        )
        return violations
    returned_set = set(returned)
    if bare:
        if policy.calprop_allprop_mode == CalPropAllpropMode.EXCLUDE:
            leaked = [tag for tag in calprops if tag in returned_set]
            if leaked:
                violations.append(
                    f"RFC 4791 §5.2 (EXCLUDE): bare DAV:allprop returned excluded properties {leaked!r}"
                )
    else:
        missing = [tag for tag in calprops if tag not in returned_set]
        if missing:
            violations.append(
                f"RFC 4791 §5.2: explicit/allprop+include PROPFIND omitted properties {missing!r}"
            )
    return violations


def _check_protected_property_rejection(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    prop_tag = op.get("property_tag")
    if not isinstance(prop_tag, str) or not prop_tag:
        raise ValueError("Test specification missing non-empty 'property_tag'")
    violations: list[str] = []
    status = resp.get("status")
    effective_status = resp.get("prop_status") if status == 207 else status
    if effective_status != 403:
        violations.append(
            f"RFC 4791 §5.2: modifying protected {prop_tag!r} must fail with 403, "
            f"got status={status!r}, prop_status={resp.get('prop_status')!r}"
        )
    if op.get("require_cannot_modify_error", True):
        errors = resp.get("error_conditions") or []
        if _CANNOT_MODIFY_PROTECTED not in errors:
            violations.append(
                f"RFC 4918 §9.2.1: protected {prop_tag!r} 403 must include {_CANNOT_MODIFY_PROTECTED}, got {errors!r}"
            )
    if "unchanged" in after and after["unchanged"] is not True:
        violations.append(
            f"RFC 4791 §5.2: protected {prop_tag!r} value changed after rejected PROPPATCH"
        )
    return violations


def _check_component_set_values(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    violations: list[str] = []
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.3: supported-calendar-component-set on calendar must be 200, got {resp.get('prop_status')!r}"
        )
        return violations
    if resp.get("non_comp_children"):
        violations.append(
            f"RFC 4791 §5.2.3: unexpected non-comp children {resp.get('non_comp_children')!r}"
        )
    comps = resp.get("components")
    expected = op.get("expected_components")
    if not isinstance(comps, list) or not comps:
        violations.append(
            f"RFC 4791 §5.2.3: supported-calendar-component-set must declare at least one comp, got {comps!r}"
        )
    elif len(comps) != len(set(comps)):
        violations.append(f"RFC 4791 §5.2.3: duplicate component entries {comps!r}")
    elif isinstance(expected, list) and sorted(comps) != sorted(expected):
        violations.append(
            f"RFC 4791 §5.2.3: advertised components {comps!r} != expected {expected!r}"
        )
    return violations


def _check_component_set_prop(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    is_cal = op.get("is_calendar")
    if not isinstance(is_cal, bool):
        raise ValueError("Test specification missing boolean 'is_calendar'")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.3: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if not is_cal:
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 4791 §5.2.3: supported-calendar-component-set on non-calendar must be 404, got {resp.get('prop_status')!r}"
            )
        return violations
    violations.extend(_check_component_set_values(op, resp))
    return violations


def _check_max_resource_size_prop(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    is_cal = op.get("is_calendar")
    if not isinstance(is_cal, bool):
        raise ValueError("Test specification missing boolean 'is_calendar'")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.5: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if not is_cal:
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 4791 §5.2.5: max-resource-size on non-calendar must be 404, got {resp.get('prop_status')!r}"
            )
        return violations
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.5: max-resource-size on calendar must be 200, got {resp.get('prop_status')!r}"
        )
        return violations
    raw = resp.get("raw_value")
    if not isinstance(raw, str) or not raw.isdigit() or int(raw) <= 0:
        violations.append(
            f"RFC 4791 §5.2.5: max-resource-size must be a positive integer, got {raw!r}"
        )
    elif "expected_size" in op and int(raw) != op["expected_size"]:
        violations.append(
            f"RFC 4791 §5.2.5: max-resource-size {int(raw)} != expected {op['expected_size']!r}"
        )
    return violations


def _check_write_rejection(
    method: str,
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    expected_err = op.get("expected_precondition")
    if not isinstance(expected_err, str) or not expected_err:
        raise ValueError(
            "Test specification missing 'expected_precondition' for failing write"
        )
    violations: list[str] = []
    status = resp.get("status")
    if status not in policy.caldav_precondition_statuses:
        violations.append(
            f"RFC 4791 §5.3.2.1: {method} violating {expected_err} must return "
            f"{sorted(policy.caldav_precondition_statuses)!r}, got {status!r}"
        )
    errors = resp.get("error_conditions") or []
    if expected_err not in errors:
        violations.append(
            f"RFC 4791 §5.3.2.1: {method} error body must include {expected_err}, got {errors!r}"
        )
    if after.get("dest_exists") is True:
        violations.append(
            f"RFC 4791 §5.3.2.1: rejected {method} must not create destination resource"
        )
    if method == "MOVE" and after.get("src_exists") is False:
        violations.append(
            "RFC 4791 §5.3.2.1: rejected MOVE must preserve source resource"
        )
    return violations


def _check_write_precondition(
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    method = op.get("method")
    should_succeed = op.get("should_succeed")
    if method not in _WRITE_METHODS or not isinstance(should_succeed, bool):
        raise ValueError(
            f"Test specification must provide method in {sorted(_WRITE_METHODS)!r} and boolean 'should_succeed'"
        )
    if should_succeed:
        status = resp.get("status")
        if status not in (200, 201, 204):
            return [
                f"RFC 4791 §5.3.2.1: compliant {method} must succeed (200/201/204), got {status!r}"
            ]
        return []
    return _check_write_rejection(str(method), op, resp, after, policy)


def _check_supported_data_entries(
    op: dict[str, Any], resp: dict[str, Any]
) -> list[str]:
    violations: list[str] = []
    if resp.get("prop_status") != 200:
        violations.append(
            f"RFC 4791 §5.2.4: supported-calendar-data on calendar must be 200, got {resp.get('prop_status')!r}"
        )
        return violations
    if resp.get("invalid_children"):
        violations.append(
            f"RFC 4791 §5.2.4/§9.6: invalid calendar-data child elements {resp.get('invalid_children')!r}"
        )
    entries = resp.get("entries")
    if not isinstance(entries, list) or not entries:
        violations.append(
            f"RFC 4791 §5.2.4: supported-calendar-data must list at least one calendar-data element, got {entries!r}"
        )
        return violations
    pairs = [
        (e.get("content-type"), e.get("version"))
        for e in entries
        if isinstance(e, dict)
    ]
    if len(pairs) != len(entries) or any(
        not isinstance(ct, str) or not ct or not isinstance(ver, str) or not ver
        for ct, ver in pairs
    ):
        violations.append(
            f"RFC 4791 §5.2.4/§9.6: each calendar-data element must specify content-type and version, got {entries!r}"
        )
    elif len(pairs) != len(set(pairs)):
        violations.append(
            f"RFC 4791 §5.2.4: duplicate calendar-data entries {entries!r}"
        )
    expected = op.get("expected_entries")
    if isinstance(expected, list):
        exp_pairs = [(e.get("content-type"), e.get("version")) for e in expected]
        if sorted(pairs) != sorted(exp_pairs):
            violations.append(
                f"RFC 4791 §5.2.4: advertised entries {entries!r} != expected {expected!r}"
            )
    return violations


def _check_supported_data_prop(
    op: dict[str, Any],
    resp: dict[str, Any],
    _after: dict[str, Any],
    _policy: PolicyConfig,
) -> list[str]:
    is_cal = op.get("is_calendar")
    if not isinstance(is_cal, bool):
        raise ValueError("Test specification missing boolean 'is_calendar'")
    violations: list[str] = []
    if resp.get("status") != 207:
        violations.append(
            f"RFC 4791 §5.2.4: PROPFIND must return 207 Multi-Status, got {resp.get('status')!r}"
        )
    if not is_cal:
        if resp.get("prop_status") != 404:
            violations.append(
                f"RFC 4791 §5.2.4: supported-calendar-data on non-calendar must be 404, got {resp.get('prop_status')!r}"
            )
        return violations
    violations.extend(_check_supported_data_entries(op, resp))
    return violations


_KindHandler = Callable[
    [dict[str, Any], dict[str, Any], dict[str, Any], PolicyConfig], list[str]
]

_CALPROP_001_HANDLERS: dict[str, _KindHandler] = {
    "description_roundtrip": _check_description_roundtrip,
    "description_proppatch": _check_description_proppatch,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
}

_CALPROP_002_HANDLERS: dict[str, _KindHandler] = {
    "component_set_prop": _check_component_set_prop,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
    "write_precondition": _check_write_precondition,
}

_CALPROP_003_HANDLERS: dict[str, _KindHandler] = {
    "supported_data_prop": _check_supported_data_prop,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
    "write_precondition": _check_write_precondition,
}

_CALPROP_004_HANDLERS: dict[str, _KindHandler] = {
    "timezone_write": _check_timezone_write,
    "timezone_query_resolution": _check_timezone_query_resolution,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
}

_CALPROP_005_HANDLERS: dict[str, _KindHandler] = {
    "max_resource_size_prop": _check_max_resource_size_prop,
    "allprop_exclusion": _check_allprop_exclusion,
    "protected_property_rejection": _check_protected_property_rejection,
    "write_precondition": _check_write_precondition,
}


def _dispatch_calprop(
    check_name: str,
    handlers: dict[str, _KindHandler],
    example: InvariantExample,
    policy: PolicyConfig,
) -> list[str]:
    op = example.operation or {}
    resp = example.response or {}
    after = example.after or {}
    kind = str(op.get("kind", ""))
    handler = handlers.get(kind)
    if handler is None:
        raise ValueError(f"Unknown {check_name} operation kind: {kind!r}")
    return handler(op, resp, after, policy)


def check_calprop_calendar_description(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-001: RFC 4791 §5.2.1 CALDAV:calendar-description."""
    return _dispatch_calprop(
        "calprop_calendar_description", _CALPROP_001_HANDLERS, example, policy
    )


def check_calprop_supported_component_set(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-002: RFC 4791 §5.2.3/§5.3.2.1 CALDAV:supported-calendar-component-set."""
    return _dispatch_calprop(
        "calprop_supported_component_set", _CALPROP_002_HANDLERS, example, policy
    )


def check_calprop_supported_calendar_data(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-003: RFC 4791 §5.2.4/§5.3.2.1 CALDAV:supported-calendar-data."""
    return _dispatch_calprop(
        "calprop_supported_calendar_data", _CALPROP_003_HANDLERS, example, policy
    )


def check_calprop_calendar_timezone(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-004: RFC 4791 §5.2.2/§5.2.10 CALDAV:calendar-timezone."""
    return _dispatch_calprop(
        "calprop_calendar_timezone", _CALPROP_004_HANDLERS, example, policy
    )


def check_calprop_max_resource_size(
    example: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-CALPROP-005: RFC 4791 §5.2.5/§5.3.2.1 CALDAV:max-resource-size."""
    return _dispatch_calprop(
        "calprop_max_resource_size", _CALPROP_005_HANDLERS, example, policy
    )


CALPROP_PREDICATES: dict[str, InvariantPredicate] = {
    "calprop_calendar_description": check_calprop_calendar_description,
    "calprop_supported_component_set": check_calprop_supported_component_set,
    "calprop_supported_calendar_data": check_calprop_supported_calendar_data,
    "calprop_calendar_timezone": check_calprop_calendar_timezone,
    "calprop_max_resource_size": check_calprop_max_resource_size,
}
