"""Domain evaluation for RFC 3744 §9.2 `DAV:acl-principal-prop-set` and §9.3 `DAV:principal-match`."""

from __future__ import annotations

from collections.abc import Sequence
from contextlib import nullcontext
from urllib.parse import unquote

from icaldav.webdav.engine.acl import (
    AccessControlEntry,
    PrincipalMatchKind,
    default_owner_acl,
    normalize_principal_href,
    parse_safe_href,
    principal_matches,
)
from icaldav.webdav.engine.expand import (
    DEFAULT_PRINCIPAL_REPORT_CONFIG,
    ExpandState,
    PrincipalReportConfig,
    extract_property_hrefs,
)
from icaldav.webdav.engine.models import (
    AclPrincipalPropSetQuery,
    PrincipalMatchQuery,
    PropstatBlock,
    WebDavMultiStatus,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.paths import (
    is_same_origin_url,
    normalize_decoded_local_path,
    prefix_wire_href,
    resolve_internal_href,
    resolve_local_href,
)
from icaldav.webdav.engine.principals import resolve_caller_principal_and_groups
from icaldav.webdav.engine.prop_eval import (
    evaluate_resource_properties,
    required_privilege_for_prop,
    resolve_single_prop,
)
from icaldav.webdav.engine.property_specs import (
    WebDavResourceKind,
    WebDavResourceTarget,
)
from icaldav.webdav.engine.propfind import PropfindDeps, build_resource_target
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    DavProp,
    encode_wire_href,
    is_infoset_value,
)
from icaldav.webdav.store.protocols import TransactionalStore
from icaldav.webdav.store.types import (
    CollectionMeta,
    CollectionPath,
    PropertyTag,
    ResourceMeta,
)

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_DISPLAYNAME_TAG = PropertyTag(DAV, DavProp.DISPLAYNAME)

SEARCHABLE_PRINCIPAL_PROPERTY_DESCRIPTIONS: tuple[tuple[PropertyTag, str], ...] = (
    (_DISPLAYNAME_TAG, "Display name"),
)
"""Default advertised RFC 3744 §9.5 searchable principal properties."""


class UnsupportedReportError(ValueError):
    """Raised when a REPORT is invoked on a resource kind that does not support it."""


# Properties that never represent target-owned principal references in DAV:principal-match.
_NON_PRINCIPAL_MATCH_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.CURRENT_USER_PRINCIPAL),
        PropertyTag(DAV, DavProp.ACL),
        PropertyTag(DAV, DavProp.INHERITED_ACL_SET),
        PropertyTag(DAV, DavProp.PRINCIPAL_COLLECTION_SET),
        PropertyTag(DAV, DavProp.ALTERNATE_URI_SET),
    }
)
# Properties that describe the caller on non-principal targets, so matching them on
# non-principals would falsely match every resource for the authenticated caller.
_CALLER_DEPENDENT_PRINCIPAL_PROPS = frozenset(
    {
        PropertyTag(DAV, DavProp.PRINCIPAL_URL),
    }
)


def evaluate_privileged_props(
    deps: PropfindDeps,
    target: WebDavResourceTarget,
    props: Sequence[PropertyTag] | None,
    granted: set[PropertyTag],
) -> WebDavResourceStatus:
    """Evaluate optional `props` on `target` enforcing per-property privileges."""
    if props is None:
        return WebDavResourceStatus(href=target.href, status_code=200)
    if not props:
        return WebDavResourceStatus(
            href=target.href,
            propstats=[PropstatBlock(status_code=200, properties={})],
        )
    return evaluate_resource_properties(
        target, props, deps.specs, granted=granted if target.acl_enabled else None
    )


def _extract_property_ace_href(
    state: ExpandState, target: WebDavResourceTarget, prop_tag: PropertyTag
) -> tuple[str, bool] | None:
    """Resolve a single principal href and dead-XML flag from an ACE's `<DAV:property>` element."""
    raw_val = resolve_single_prop(target, prop_tag, state.deps.specs)
    if raw_val is None:
        return None
    hrefs = extract_property_hrefs(
        prop_tag, raw_val, extra_href_set_props=state.config.extra_href_set_props
    )
    if len(hrefs) != 1:
        return None
    return hrefs[0], is_infoset_value(raw_val)


def _format_origin_base(origin: tuple[str, str, int]) -> str:
    """Format `(scheme, host, port)` as a URL origin omitting default HTTP/HTTPS ports."""
    scheme, host, port = origin
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    if port == default_port:
        return f"{scheme}://{formatted_host}"
    return f"{scheme}://{formatted_host}:{port}"


def _promote_to_absolute_href(
    href: str, origin: tuple[str, str, int], base_path: str
) -> str:
    """Promote a validated local path-absolute `href` to a percent-encoded absolute URI."""
    return (
        f"{_format_origin_base(origin)}"
        f"{encode_wire_href(prefix_wire_href(href, base_path))}"
    )


def _is_valid_external_http_url(
    raw: str, origin: tuple[str, str, int] | None, base_path: str
) -> bool:
    """Return True for safe cross-origin `http(s)` URIs without dot-segments or mismatched `base_path`."""
    parsed = parse_safe_href(raw)
    if parsed is None or parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    # Skip same-origin URLs rejected above (e.g. wrong mount prefix) instead of emitting a 404 alias.
    if base_path and is_same_origin_url(parsed, origin):
        return False
    return all(unquote(seg) not in (".", "..") for seg in parsed.path.split("/"))


def _resolve_ace_principal_ref(
    state: ExpandState,
    target: WebDavResourceTarget,
    ace: AccessControlEntry,
) -> tuple[str, str | None, str] | None:
    """Resolve one ACE to `(display_href, canonical_local_href, dedup_key)` or `None` if skipped."""
    raw_href: str | None = None
    is_dead_xml = False
    if ace.principal_kind == PrincipalMatchKind.HREF:
        raw_href = ace.principal_href
    elif (
        ace.principal_kind == PrincipalMatchKind.PROPERTY
        and ace.principal_property is not None
    ):
        extracted = _extract_property_ace_href(state, target, ace.principal_property)
        if extracted is not None:
            raw_href, is_dead_xml = extracted
    cleaned = raw_href.strip() if raw_href else ""
    if not cleaned:
        return None
    is_local_path = cleaned.startswith("/") and not cleaned.startswith("//")
    local_href = (
        normalize_decoded_local_path(cleaned)
        if is_local_path and not is_dead_xml
        else resolve_local_href(cleaned, state.origin, base_path=state.base_path)
    )
    if local_href is None and not _is_valid_external_http_url(
        cleaned, state.origin, state.base_path
    ):
        return None
    # Use canonical path-absolute form for local refs so same-origin absolute ACEs match 200 entries.
    display_href = local_href if local_href is not None else cleaned
    dedup_key = (
        normalize_principal_href(local_href) if local_href is not None else cleaned
    )
    return display_href, local_href, dedup_key


def _collect_acl_principal_refs(
    state: ExpandState,
    target: WebDavResourceTarget,
) -> list[tuple[str, str | None]]:
    """Extract ordered, deduplicated `(display_href, canonical_local_href)` pairs from `target`'s ACL."""
    seen: set[str] = set()
    refs: list[tuple[str, str | None]] = []
    aces = (
        target.acl if target.acl is not None else default_owner_acl(target.owner_href)
    )
    for ace in aces:
        resolved = _resolve_ace_principal_ref(state, target, ace)
        if resolved is None:
            continue
        display_href, local_href, dedup_key = resolved
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        refs.append((display_href, local_href))
    return refs


async def _evaluate_acl_principal_entry(
    state: ExpandState,
    display_href: str,
    local_href: str | None,
    props: Sequence[PropertyTag],
) -> WebDavResourceStatus:
    """Resolve one ACL principal entry enforcing `DAV:read` before existence."""
    state.consume_expansion()
    if local_href is None:
        return WebDavResourceStatus(href=display_href, status_code=404)
    granted = await state.granted_privileges(local_href)
    if _READ_PRIV not in granted:
        return WebDavResourceStatus(href=display_href, status_code=403)
    target = await state.load_target(local_href)
    if target is None or target.kind != WebDavResourceKind.PRINCIPAL:
        return WebDavResourceStatus(href=display_href, status_code=404)
    return evaluate_privileged_props(state.deps, target, props, granted)


async def evaluate_acl_principal_prop_set(
    deps: PropfindDeps,
    query: AclPrincipalPropSetQuery,
    *,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.2 `DAV:acl-principal-prop-set` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    props = query.props if query.props is not None else ()
    store_tx = (
        deps.store.transaction(write=False)
        if isinstance(deps.store, TransactionalStore)
        else nullcontext()
    )
    principal_tx = (
        deps.principal_store.transaction(write=False)
        if isinstance(deps.principal_store, TransactionalStore)
        else nullcontext()
    )
    async with store_tx:
        async with principal_tx:
            (
                caller_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(
                deps.principal_store, query.user_id
            )
            state = ExpandState(
                deps=deps,
                caller_known=caller_known,
                caller=caller,
                caller_groups=caller_groups,
                origin=origin,
                base_path=base_path,
                config=config,
            )
            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")
            if deps.principal_store is None:
                return WebDavMultiStatus(responses=[])
            refs = _collect_acl_principal_refs(state, target)
            responses = [
                await _evaluate_acl_principal_entry(
                    state, display_href, local_href, props
                )
                for display_href, local_href in refs
            ]
            # RFC 4918 §8.3: keep every <DAV:href> in one Multi-Status response in the same format
            # while retaining seeded non-origin http(s) ACE 404 entries per RFC 3744 §9.2.
            if state.origin is not None and any(
                local_href is None for _display_href, local_href in refs
            ):
                responses = [
                    WebDavResourceStatus(
                        href=(
                            _promote_to_absolute_href(
                                resp.href, state.origin, state.base_path
                            )
                            if local_href is not None
                            else resp.href
                        ),
                        propstats=resp.propstats,
                        status_code=resp.status_code,
                        error_condition=resp.error_condition,
                    )
                    for resp, (_display_href, local_href) in zip(
                        responses, refs, strict=True
                    )
                ]
    return WebDavMultiStatus(responses=responses)


def _is_matchable_principal_property(
    target_kind: WebDavResourceKind,
    prop_tag: PropertyTag,
    config: PrincipalReportConfig,
) -> bool:
    """Return True when `prop_tag` identifies target-owned principal hrefs on `target_kind`."""
    if prop_tag in _NON_PRINCIPAL_MATCH_PROPS:
        return False
    if target_kind != WebDavResourceKind.PRINCIPAL and (
        prop_tag in _CALLER_DEPENDENT_PRINCIPAL_PROPS
        or prop_tag in config.extra_caller_dependent_principal_props
    ):
        return False
    return True


def _target_matches_principal_property(
    state: ExpandState,
    target: WebDavResourceTarget,
    prop_tag: PropertyTag,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> bool:
    """Return True when `prop_tag` on `target` contains an href matching the current user."""
    if norm_caller is None or not _is_matchable_principal_property(
        target.kind, prop_tag, state.config
    ):
        return False
    raw_val = resolve_single_prop(target, prop_tag, state.deps.specs)
    if raw_val is None:
        return False
    is_dead_xml = is_infoset_value(raw_val)
    for raw_href in extract_property_hrefs(
        prop_tag, raw_val, extra_href_set_props=state.config.extra_href_set_props
    ):
        local_href = (
            resolve_local_href(raw_href, state.origin, base_path=state.base_path)
            if is_dead_xml
            else resolve_internal_href(raw_href, state.origin)
        )
        if local_href is None:
            continue
        if principal_matches(
            normalize_principal_href(local_href), norm_caller, norm_groups
        ):
            return True
    return False


async def _evaluate_match_self(
    state: ExpandState,
    cand_href: str,
    query: PrincipalMatchQuery,
    granted: set[PropertyTag],
    norm_caller: str | None,
    norm_groups: frozenset[str],
    cand_target: WebDavResourceTarget | None,
) -> WebDavResourceStatus | None:
    """Evaluate `<DAV:self/>` matching for a single readable candidate."""
    if norm_caller is None or not principal_matches(
        normalize_principal_href(cand_href), norm_caller, norm_groups
    ):
        return None
    target = cand_target or await state.load_target(cand_href)
    if target is None or target.kind != WebDavResourceKind.PRINCIPAL:
        return None
    return evaluate_privileged_props(state.deps, target, query.props, granted)


async def _evaluate_match_candidate(
    state: ExpandState,
    cand_href: str,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
    *,
    cand_target: WebDavResourceTarget | None = None,
) -> WebDavResourceStatus | None:
    """Check ACL visibility and `<DAV:self>` / `<DAV:principal-property>` match for one candidate."""
    granted = await state.granted_privileges(cand_href)
    if _READ_PRIV not in granted:
        return None
    if query.self_match:
        return await _evaluate_match_self(
            state, cand_href, query, granted, norm_caller, norm_groups, cand_target
        )
    assert query.principal_property is not None
    if (
        required_privilege_for_prop(query.principal_property, state.deps.specs)
        not in granted
    ):
        return None
    target = cand_target or await state.load_target(cand_href)
    if target is None:
        return None
    if not _target_matches_principal_property(
        state,
        target,
        query.principal_property,
        norm_caller,
        norm_groups,
    ):
        return None
    return evaluate_privileged_props(state.deps, target, query.props, granted)


async def _evaluate_match_principals(
    state: ExpandState,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across all registered principal resources."""
    if state.deps.principal_store is None:
        return []
    results: list[WebDavResourceStatus] = []
    for p in await state.deps.principal_store.list_principals():
        entry = await _evaluate_match_candidate(
            state, p.principal_path, query, norm_caller, norm_groups
        )
        if entry is not None:
            results.append(entry)
    return results


async def _evaluate_match_collection_resources(
    state: ExpandState,
    coll: CollectionPath,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
    *,
    parent_collection_kind: str | None = None,
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across member resources of `coll`."""
    if query.self_match:
        return []
    results: list[WebDavResourceStatus] = []
    for child in await state.deps.store.list_children(coll):
        if isinstance(child, ResourceMeta):
            cand_target = await build_resource_target(
                state.deps,
                child,
                caller=state.caller,
                caller_groups=state.caller_groups,
                parent_collection_kind=parent_collection_kind,
            )
            if entry := await _evaluate_match_candidate(
                state,
                child.path.canonical,
                query,
                norm_caller,
                norm_groups,
                cand_target=cand_target,
            ):
                results.append(entry)
    return results


async def _evaluate_match_root_child(
    state: ExpandState,
    child: CollectionMeta | ResourceMeta,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    if isinstance(child, ResourceMeta):
        cand_target = await build_resource_target(
            state.deps,
            child,
            caller=state.caller,
            caller_groups=state.caller_groups,
        )
        entry = await _evaluate_match_candidate(
            state,
            child.path.canonical,
            query,
            norm_caller,
            norm_groups,
            cand_target=cand_target,
        )
        return [entry] if entry is not None else []
    if child.path.canonical in ("/principals", "/.well-known"):
        return []
    coll_href = f"{child.path.canonical}/"
    if _READ_PRIV not in await state.granted_privileges(coll_href):
        return []
    results: list[WebDavResourceStatus] = []
    if entry := await _evaluate_match_candidate(
        state, coll_href, query, norm_caller, norm_groups
    ):
        results.append(entry)
    child_kind = (
        state.deps.collection_classifier(child)
        if state.deps.collection_classifier is not None
        else None
    )
    results.extend(
        await _evaluate_match_collection_resources(
            state,
            child.path,
            query,
            norm_caller,
            norm_groups,
            parent_collection_kind=child_kind,
        )
    )
    return results


async def _evaluate_match_root_members(
    state: ExpandState,
    query: PrincipalMatchQuery,
    norm_caller: str | None,
    norm_groups: frozenset[str],
) -> list[WebDavResourceStatus]:
    """Evaluate `DAV:principal-match` across all readable descendants beneath `/`."""
    results: list[WebDavResourceStatus] = []
    if (
        state.deps.principal_store is not None
        and _READ_PRIV in await state.granted_privileges("/principals/")
    ):
        if not query.self_match and (
            entry := await _evaluate_match_candidate(
                state, "/principals/", query, norm_caller, norm_groups
            )
        ):
            results.append(entry)
        results.extend(
            await _evaluate_match_principals(state, query, norm_caller, norm_groups)
        )
    if query.self_match:
        return results
    for child in await state.deps.store.list_children(CollectionPath(path="/")):
        results.extend(
            await _evaluate_match_root_child(
                state, child, query, norm_caller, norm_groups
            )
        )
    return results


async def evaluate_principal_match(
    deps: PropfindDeps,
    query: PrincipalMatchQuery,
    *,
    origin: tuple[str, str, int] | None = None,
    base_path: str = "",
    config: PrincipalReportConfig = DEFAULT_PRINCIPAL_REPORT_CONFIG,
) -> WebDavMultiStatus:
    """Evaluate an RFC 3744 §9.3 `DAV:principal-match` REPORT."""
    canonical_href = normalize_decoded_local_path(query.href)
    if canonical_href is None:
        raise FileNotFoundError(f"Resource not found: {query.href}")

    store_tx = (
        deps.store.transaction(write=False)
        if isinstance(deps.store, TransactionalStore)
        else nullcontext()
    )
    principal_tx = (
        deps.principal_store.transaction(write=False)
        if isinstance(deps.principal_store, TransactionalStore)
        else nullcontext()
    )
    async with store_tx:
        async with principal_tx:
            (
                caller_known,
                caller,
                caller_groups,
            ) = await resolve_caller_principal_and_groups(
                deps.principal_store, query.user_id
            )
            state = ExpandState(
                deps=deps,
                caller_known=caller_known,
                caller=caller,
                caller_groups=caller_groups,
                origin=origin,
                base_path=base_path,
                config=config,
            )
            target = await state.load_target(canonical_href)
            if target is None:
                raise FileNotFoundError(f"Resource not found: {query.href}")
            if target.kind in (
                WebDavResourceKind.PRINCIPAL,
                WebDavResourceKind.RESOURCE,
            ):
                raise UnsupportedReportError(
                    f"DAV:principal-match REPORT is not supported on {target.kind}"
                )

            norm_caller = (
                normalize_principal_href(caller.principal_path)
                if caller_known and caller is not None
                else None
            )
            norm_groups = (
                frozenset(normalize_principal_href(g) for g in caller_groups)
                if norm_caller is not None
                else frozenset()
            )

            if canonical_href == "/principals/":
                responses = await _evaluate_match_principals(
                    state, query, norm_caller, norm_groups
                )
            elif target.kind == WebDavResourceKind.ROOT:
                responses = await _evaluate_match_root_members(
                    state, query, norm_caller, norm_groups
                )
            else:
                responses = await _evaluate_match_collection_resources(
                    state,
                    CollectionPath(path=canonical_href.rstrip("/") or "/"),
                    query,
                    norm_caller,
                    norm_groups,
                    parent_collection_kind=target.collection_kind,
                )
    return WebDavMultiStatus(responses=responses)
