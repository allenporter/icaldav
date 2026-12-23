"""WebDAV COPY and MOVE invariant predicates (`I-COPYMOVE-001` .. `I-COPYMOVE-003`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import CopyDeadPropertiesMode, PolicyConfig
from .common import InvariantPredicate, check_dav_error_body, is_strong_etag

_CALDAV_NO_UID_CONFLICT_TAG = "{urn:ietf:params:xml:ns:caldav}no-uid-conflict"


def _check_copymove_destination_and_overwrite(
    ex: InvariantExample, _policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-001: Destination header validation and Overwrite semantics."""
    op = ex.operation or {}
    resp = ex.response or {}
    before = ex.before or {}
    after = ex.after or {}
    violations: list[str] = []
    expected_statuses = op.get("expected_statuses")
    if isinstance(expected_statuses, list) and expected_statuses:
        if resp.get("status") not in expected_statuses:
            violations.append(
                f"Expected HTTP status in {expected_statuses!r}, got {resp.get('status')!r}"
            )
    else:
        expected_status = op.get("expected_status")
        if resp.get("status") != expected_status:
            violations.append(
                f"Expected HTTP {expected_status!r}, got {resp.get('status')!r}"
            )
    if op.get("preserve_dest") and after.get("dest_body") != before.get("dest_body"):
        violations.append(
            "Destination body must remain unchanged when COPY/MOVE is rejected"
        )
    if op.get("preserve_src") and after.get("src_body") != before.get("src_body"):
        violations.append(
            "Source body must remain unchanged when COPY/MOVE is rejected"
        )
    if op.get("must_not_create_parent") and after.get("parent_exists"):
        violations.append(
            "RFC 4918 §9.8.5: server MUST NOT auto-create missing parent collection on 409"
        )
    return violations


def _check_copymove_dead_props(
    method: str,
    overwrote: bool,
    src_props: dict[str, Any],
    dest_props: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    if method == "MOVE":
        if dest_props != src_props:
            return [
                f"RFC 4918 §9.9.1/§9.9.3: MOVE dest dead props {dest_props!r} != src {src_props!r}"
            ]
        return []
    if policy.copy_dead_properties_mode == CopyDeadPropertiesMode.DUPLICATE:
        if not overwrote and dest_props != src_props:
            return [
                f"CopyDeadPropertiesMode.DUPLICATE (201): dest dead props {dest_props!r} != src {src_props!r}"
            ]
        missing = {
            k: v
            for k, v in src_props.items()
            if k not in dest_props or dest_props[k] != v
        }
        if missing:
            return [
                f"CopyDeadPropertiesMode.DUPLICATE: source dead props missing on dest: {missing!r}"
            ]
        return []
    # MAY_OMIT: on unmapped 201, dest_props must be a subset of src_props
    if not overwrote:
        extra = {
            k: v
            for k, v in dest_props.items()
            if k not in src_props or src_props[k] != v
        }
        if extra:
            return [f"COPY (201) invented unexpected dead props on dest: {extra!r}"]
    return []


def _check_copymove_sync_deltas(
    method: str,
    overwrote: bool,
    src_href: Any,
    dest_href: Any,
    before: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    dest_changed = after.get("dest_sync_changed") or []
    dest_removed = after.get("dest_sync_removed") or []
    src_changed = after.get("src_sync_changed") or []
    src_removed = after.get("src_sync_removed") or []
    # RFC 6578 §3.5.1 + RFC 4918 §9.8.4/§8.6: on identical-body in-place COPY overwrite
    # where the server preserves dest_etag, dest was neither newly mapped nor had its ETag
    # change, so reporting it in dest_sync_changed is not required.
    dest_must_be_reported = (
        method == "MOVE"
        or not overwrote
        or after.get("dest_etag") != before.get("dest_etag")
    )
    if dest_must_be_reported and dest_href not in dest_changed:
        violations.append(
            f"RFC 6578 §3.5.1: dest {dest_href!r} not in dest_sync_changed {dest_changed!r}"
        )
    if dest_href in dest_removed:
        violations.append(
            f"RFC 6578 §3.5.1: dest {dest_href!r} MUST NOT appear in dest_sync_removed {dest_removed!r}"
        )
    if src_href in src_changed:
        violations.append(
            f"{method}: source {src_href!r} MUST NOT appear in src_sync_changed {src_changed!r}"
        )
    if method == "MOVE":
        if src_href not in src_removed:
            violations.append(
                f"RFC 6578 §3.5.2: MOVE source {src_href!r} missing from src_sync_removed {src_removed!r}"
            )
    elif src_href in src_removed:
        violations.append(
            f"COPY must not emit tombstone for source {src_href!r}: {src_removed!r}"
        )
    return violations


def _check_copymove_state_props_and_sync(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-002: COPY/MOVE state, dead properties, ETag, and RFC 6578 sync deltas."""
    op = ex.operation or {}
    before = ex.before or {}
    after = ex.after or {}
    method = op.get("method")
    if method not in ("COPY", "MOVE"):
        return [f"Unknown COPY/MOVE method: {method!r}"]
    overwrote = bool(op.get("overwrote"))
    violations: list[str] = []

    if method == "COPY" and (
        not after.get("src_exists") or after.get("src_body") != before.get("src_body")
    ):
        violations.append("COPY must preserve source resource intact")
    if method == "MOVE" and after.get("src_exists"):
        violations.append("MOVE must remove source resource")
    if not after.get("dest_exists") or after.get("dest_body") != before.get("src_body"):
        violations.append(f"{method} must write source body to destination")

    dest_etag = after.get("dest_etag")
    if not is_strong_etag(dest_etag):
        violations.append(f"Destination must have a strong ETag, got {dest_etag!r}")
    if (
        overwrote
        and before.get("dest_body") is not None
        and before.get("src_body") != before.get("dest_body")
        and dest_etag == before.get("dest_etag")
    ):
        violations.append(
            f"RFC 4918 §8.8: overwrite with different body reused old ETag {dest_etag!r}"
        )

    violations.extend(
        _check_copymove_dead_props(
            str(method),
            overwrote,
            before.get("src_dead_props") or {},
            after.get("dest_dead_props") or {},
            policy,
        )
    )
    violations.extend(
        _check_copymove_sync_deltas(
            str(method),
            overwrote,
            op.get("src_href"),
            op.get("dest_href"),
            before,
            after,
        )
    )
    return violations


def _check_copymove_caldav_uid_precondition(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-003: RFC 4791 §5.3.2.1 CALDAV:no-uid-conflict on COPY and MOVE."""
    resp = ex.response or {}
    before = ex.before or {}
    after = ex.after or {}
    violations: list[str] = []
    if resp.get("status") not in policy.caldav_precondition_statuses:
        violations.append(
            f"Expected precondition status in {sorted(policy.caldav_precondition_statuses)}, got {resp.get('status')!r}"
        )
    violations.extend(
        check_dav_error_body(resp.get("body"), _CALDAV_NO_UID_CONFLICT_TAG)
    )
    if after.get("src_members") != before.get("src_members"):
        violations.append("Rejected COPY/MOVE must leave source collection unchanged")
    if after.get("dest_members") != before.get("dest_members"):
        violations.append(
            "Rejected COPY/MOVE must leave destination collection unchanged"
        )
    return violations


COPYMOVE_PREDICATES: dict[str, InvariantPredicate] = {
    "copymove_destination_and_overwrite": _check_copymove_destination_and_overwrite,
    "copymove_state_props_and_sync": _check_copymove_state_props_and_sync,
    "copymove_caldav_uid_precondition": _check_copymove_caldav_uid_precondition,
}
