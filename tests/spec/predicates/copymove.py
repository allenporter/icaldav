"""WebDAV COPY and MOVE invariant predicates (`I-COPYMOVE-001` .. `I-COPYMOVE-005`)."""

from __future__ import annotations

from typing import Any

from ..invariant_schema import InvariantExample
from ..oracle_policy import (
    CollectionTransferErrorMode,
    CollectionTransferLockedDescendantMode,
    CollectionTransferMultiStatusMode,
    CopyDeadPropertiesMode,
    CopyDepthZeroOverwriteMode,
    MoveOverwriteDestLockMode,
    PolicyConfig,
)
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
        raise ValueError(f"Unknown COPY/MOVE method: {method!r}")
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


def _check_non_cacheable(resp: dict[str, Any]) -> list[str]:
    raw = str(resp.get("cache_control") or "")
    # Bare tokens only: RFC 9111 §5.2.2.4 parameterized no-cache="field" still caches the body.
    directives = {tok.strip().lower() for tok in raw.split(",") if tok.strip()}
    if "no-store" in directives or "no-cache" in directives:
        return []
    return [
        f"RFC 4918 §9.8/§9.9: response MUST NOT be cached, got Cache-Control={resp.get('cache_control')!r}"
    ]


def _check_expected_status(op: dict[str, Any], resp: dict[str, Any]) -> list[str]:
    expected_statuses = op.get("expected_statuses")
    status = resp.get("status")
    if isinstance(expected_statuses, list) and expected_statuses:
        if status not in expected_statuses:
            return [f"Expected HTTP status in {expected_statuses!r}, got {status!r}"]
        return []
    expected_status = op.get("expected_status")
    if status != expected_status:
        return [f"Expected HTTP {expected_status!r}, got {status!r}"]
    return []


_EXPECTED_DESCENDANT_STATUS = {
    "locked_descendant": 423,
    "forbidden": 403,
}


def _check_descendant_207_body(
    op: dict[str, Any], resp: dict[str, Any], policy: PolicyConfig
) -> list[str]:
    violations: list[str] = []
    error_statuses: dict[str, int] = resp.get("error_statuses") or {}
    error_href = op.get("error_href")
    if error_href:
        got_code = error_statuses.get(error_href)
        expected_code = _EXPECTED_DESCENDANT_STATUS.get(str(op.get("error_kind")))
        if got_code is None:
            violations.append(
                f"207 Multi-Status missing failing descendant href {error_href!r}: {error_statuses!r}"
            )
        elif got_code < 400 or (
            expected_code is not None and got_code != expected_code
        ):
            violations.append(
                f"207 Multi-Status entry {error_href!r} expected error status "
                f"{expected_code or '>=400'}, got {got_code!r}"
            )
    if (
        policy.collection_transfer_multistatus_mode
        == CollectionTransferMultiStatusMode.OMIT_424_AND_201_204
    ):
        forbidden = {
            href: code
            for href, code in error_statuses.items()
            if code in (424, 201, 204)
        }
        if forbidden:
            violations.append(
                f"207 Multi-Status SHOULD NOT contain 424/201/204 entries: {forbidden!r}"
            )
    return violations


def _check_partial_descendant_state(
    op: dict[str, Any],
    after: dict[str, Any],
    *,
    is_move: bool,
) -> list[str]:
    error_href = op.get("error_href")
    if not error_href:
        return []
    failing_name = str(error_href).rstrip("/").rsplit("/", 1)[-1]
    error_side = op.get("error_side", "source")
    dest_members = after.get("dest_members") or {}
    if error_side == "destination":
        if failing_name not in dest_members:
            return [
                f"Failing destination member {error_href!r} must remain at destination"
            ]
        return []
    violations: list[str] = []
    if failing_name in dest_members:
        violations.append(
            f"Failing source member {error_href!r} must not appear at destination"
        )
    if is_move:
        if not after.get("src_exists"):
            violations.append("Partial MOVE with failing source must keep source")
        elif failing_name not in (after.get("src_members") or {}):
            violations.append(
                f"Failing source member {error_href!r} must remain at source"
            )
    return violations


def _check_descendant_state(
    before: dict[str, Any],
    op: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
    *,
    is_move: bool,
) -> list[str]:
    if (
        policy.collection_transfer_error_mode
        == CollectionTransferErrorMode.ATOMIC_ROLLBACK
    ):
        violations: list[str] = []
        if after.get("dest_exists") != before.get("dest_exists") or after.get(
            "dest_members"
        ) != before.get("dest_members"):
            violations.append("Atomic rollback must leave destination unchanged")
        if not after.get("src_exists") or after.get("src_members") != before.get(
            "src_members"
        ):
            violations.append("Atomic rollback must leave source unchanged")
        return violations
    return _check_partial_descendant_state(op, after, is_move=is_move)


def _check_descendant_transfer_error(
    before: dict[str, Any],
    op: dict[str, Any],
    resp: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
    *,
    is_move: bool,
) -> list[str]:
    allow_423 = (
        op.get("error_kind") == "locked_descendant"
        and policy.collection_transfer_locked_descendant_mode
        == CollectionTransferLockedDescendantMode.MAY_DIRECT_423
    )
    allowed = (207, 423) if allow_423 else (207,)
    status = resp.get("status")
    violations: list[str] = []
    if status not in allowed:
        violations.append(
            f"Descendant error expected status in {list(allowed)!r}, got {status!r}"
        )
    if status == 207:
        violations.extend(_check_descendant_207_body(op, resp, policy))
    violations.extend(
        _check_descendant_state(before, op, after, policy, is_move=is_move)
    )
    return violations


def _check_rejected_collection_transfer(
    method: str,
    before: dict[str, Any],
    after: dict[str, Any],
) -> list[str]:
    violations: list[str] = []
    if after.get("src_members") != before.get("src_members"):
        violations.append(f"Rejected collection {method} must leave src unchanged")
    if after.get("dest_members") != before.get("dest_members"):
        violations.append(f"Rejected collection {method} must leave dest unchanged")
    return violations


def _check_copy_depth_zero_members(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    overwrote: bool,
    policy: PolicyConfig,
) -> list[str]:
    dest_members = after.get("dest_members")
    if not overwrote:
        return (
            []
            if dest_members == {}
            else [
                f"COPY Depth:0 to unmapped URL must not copy members, got {dest_members!r}"
            ]
        )
    if (
        policy.copy_depth_zero_overwrite_mode
        == CopyDepthZeroOverwriteMode.CLEAR_DEST_MEMBERS
    ):
        return (
            []
            if dest_members == {}
            else [
                f"CLEAR_DEST_MEMBERS expects empty dest on Depth:0 overwrite, got {dest_members!r}"
            ]
        )
    if dest_members not in ({}, before.get("dest_members")):
        return [
            f"COPY Depth:0 overwrite must never merge members, got {dest_members!r}"
        ]
    return []


def _check_copy_members_and_isolation(
    before: dict[str, Any],
    op: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    overwrote = bool(op.get("overwrote"))
    depth = str(op.get("depth", "infinity"))
    violations: list[str] = []
    if not after.get("src_exists") or after.get("src_members") != before.get(
        "src_members"
    ):
        violations.append("Collection COPY must preserve source collection intact")
    if not after.get("dest_exists"):
        violations.append("Collection COPY must create destination collection")
        return violations
    if after.get("dest_kind") != before.get("src_kind"):
        violations.append(
            f"Collection COPY kind mismatch: got {after.get('dest_kind')!r}, expected {before.get('src_kind')!r}"
        )
    if depth == "0":
        violations.extend(
            _check_copy_depth_zero_members(
                before, after, overwrote=overwrote, policy=policy
            )
        )
    elif after.get("dest_members") != before.get("src_members"):
        violations.append(
            f"RFC 4918 §9.8.3/§9.8.4: dest members {after.get('dest_members')!r} != src {before.get('src_members')!r}"
        )
    violations.extend(
        _check_copymove_dead_props(
            "COPY",
            overwrote,
            before.get("src_dead_props") or {},
            after.get("dest_dead_props") or {},
            policy,
        )
    )
    if after.get("dest_acl_copied"):
        violations.append("RFC 3744 §7.4: COPY must NOT copy source DAV:acl")
    if after.get("dest_locks_duplicated"):
        violations.append("RFC 4918 §7.6: COPY must NOT duplicate source write locks")
    return violations


def _check_collection_copy_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-004: RFC 4918 §9.8.3/§9.8.4/§7.6 & RFC 3744 §7.4 collection COPY."""
    before, op, resp, after = (
        ex.before or {},
        ex.operation or {},
        ex.response or {},
        ex.after or {},
    )
    violations = _check_non_cacheable(resp)
    if op.get("descendant_error"):
        return violations + _check_descendant_transfer_error(
            before, op, resp, after, policy, is_move=False
        )
    violations.extend(_check_expected_status(op, resp))
    if op.get("rejected"):
        return violations + _check_rejected_collection_transfer("COPY", before, after)
    return violations + _check_copy_members_and_isolation(before, op, after, policy)


def _check_move_overwrite_sync(op: dict[str, Any], after: dict[str, Any]) -> list[str]:
    changed = set(after.get("dest_sync_changed") or [])
    removed = set(after.get("dest_sync_removed") or [])
    expected_removed = set(op.get("expected_sync_removed") or [])
    expected_changed = set(op.get("expected_sync_changed") or [])
    violations: list[str] = []
    if not expected_removed.issubset(removed):
        violations.append(
            f"RFC 6578 §3.5.2: missing removed hrefs {sorted(expected_removed - removed)!r}"
        )
    if not expected_changed.issubset(changed):
        violations.append(
            f"RFC 6578 §3.5.1: missing changed hrefs {sorted(expected_changed - changed)!r}"
        )
    if expected_changed & removed:
        violations.append(
            f"RFC 6578 §3.5.1: remapped hrefs must not appear in removed: {sorted(expected_changed & removed)!r}"
        )
    return violations


def _check_move_locks_and_sync(
    before: dict[str, Any],
    op: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if after.get("src_lock_moved"):
        violations.append("RFC 4918 §7.6: MOVE must NOT move source write locks")
    if (
        before.get("dest_had_lock")
        and policy.move_overwrite_dest_lock_mode
        == MoveOverwriteDestLockMode.PRESERVE_DEST_LOCK
        and not after.get("dest_lock_active")
    ):
        violations.append(
            "MoveOverwriteDestLockMode.PRESERVE_DEST_LOCK: destination lock must remain active"
        )
    if (
        op.get("overwrote")
        and before.get("src_kind") == "calendar"
        and before.get("dest_kind") == "calendar"
    ):
        violations.extend(_check_move_overwrite_sync(op, after))
    return violations


def _check_move_state_and_metadata(
    before: dict[str, Any],
    op: dict[str, Any],
    after: dict[str, Any],
    policy: PolicyConfig,
) -> list[str]:
    violations: list[str] = []
    if after.get("src_exists"):
        violations.append("Collection MOVE must remove source collection")
    if not after.get("dest_exists"):
        violations.append("Collection MOVE must create destination collection")
        return violations
    if after.get("dest_kind") != before.get("src_kind"):
        violations.append(
            f"Collection MOVE kind mismatch: got {after.get('dest_kind')!r}, expected {before.get('src_kind')!r}"
        )
    if after.get("dest_members") != before.get("src_members"):
        violations.append(
            f"RFC 4918 §9.9.2: dest members {after.get('dest_members')!r} != src {before.get('src_members')!r}"
        )
    violations.extend(
        _check_copymove_dead_props(
            "MOVE",
            bool(op.get("overwrote")),
            before.get("src_dead_props") or {},
            after.get("dest_dead_props") or {},
            policy,
        )
    )
    if "src_acl" in before and after.get("dest_acl") != before.get("src_acl"):
        violations.append(
            f"RFC 3744 §7.3: MOVE altered DAV:acl: {after.get('dest_acl')!r} != {before.get('src_acl')!r}"
        )
    violations.extend(_check_move_locks_and_sync(before, op, after, policy))
    return violations


def _check_collection_move_semantics(
    ex: InvariantExample, policy: PolicyConfig
) -> list[str]:
    """I-COPYMOVE-005: RFC 4918 §9.9.1–§9.9.3/§7.6 & RFC 3744 §7.3 collection MOVE."""
    before, op, resp, after = (
        ex.before or {},
        ex.operation or {},
        ex.response or {},
        ex.after or {},
    )
    violations = _check_non_cacheable(resp)
    if op.get("descendant_error"):
        return violations + _check_descendant_transfer_error(
            before, op, resp, after, policy, is_move=True
        )
    violations.extend(_check_expected_status(op, resp))
    if op.get("rejected"):
        return violations + _check_rejected_collection_transfer("MOVE", before, after)
    return violations + _check_move_state_and_metadata(before, op, after, policy)


COPYMOVE_PREDICATES: dict[str, InvariantPredicate] = {
    "copymove_destination_and_overwrite": _check_copymove_destination_and_overwrite,
    "copymove_state_props_and_sync": _check_copymove_state_props_and_sync,
    "copymove_caldav_uid_precondition": _check_copymove_caldav_uid_precondition,
    "collection_copy_semantics": _check_collection_copy_semantics,
    "collection_move_semantics": _check_collection_move_semantics,
}
