"""Pure WebDAV property evaluation helpers (PROPFIND and explicit projections)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

from icaldav.webdav.engine.acl import (
    default_owner_acl,
    evaluate_privileges,
    flatten_non_abstract_privileges,
)
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    SpecialPropertyValue,
    WebDavResourceStatus,
)
from icaldav.webdav.protocol import DAV, DavPrivilege
from icaldav.webdav.store.types import PropertyTag

if TYPE_CHECKING:
    from icaldav.webdav.engine.property_specs import PropertySpec, WebDavResourceTarget

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def required_privilege_for_prop(
    tag: PropertyTag,
    specs: Mapping[PropertyTag, PropertySpec],
) -> PropertyTag:
    """Return the RFC 3744 Appendix B privilege required to read `tag`."""
    spec = specs.get(tag)
    return spec.read_privilege if spec is not None else _READ_PRIV


def required_privileges_for_props(
    requested_props: Sequence[PropertyTag] | None,
    specs: Mapping[PropertyTag, PropertySpec],
) -> tuple[PropertyTag, ...]:
    """Return unique RFC 3744 privileges required to read `requested_props`."""
    if not requested_props:
        return (_READ_PRIV,)
    required: list[PropertyTag] = []
    for tag in requested_props:
        priv = required_privilege_for_prop(tag, specs)
        if priv not in required:
            required.append(priv)
    return tuple(required)


def required_privileges_for_propfind(
    request: PropfindRequest,
    specs: Mapping[PropertyTag, PropertySpec],
) -> tuple[PropertyTag, ...]:
    """Return required target privileges for a PROPFIND request."""
    if request.mode == PropfindMode.PROPNAME:
        return (_READ_PRIV,)
    if request.mode == PropfindMode.ALLPROP:
        extra = tuple(
            priv
            for priv in required_privileges_for_props(request.props, specs)
            if priv != _READ_PRIV
        )
        return (_READ_PRIV, *extra)
    return required_privileges_for_props(request.props, specs)


def _granted_privileges(
    ctx: WebDavResourceTarget,
    *,
    caller_known: bool,
) -> set[PropertyTag]:
    if not ctx.acl_enabled:
        return set(flatten_non_abstract_privileges(ctx.supported_privileges))
    if not caller_known:
        return set()
    aces = ctx.acl if ctx.acl is not None else default_owner_acl(ctx.owner_href)
    return set(
        evaluate_privileges(
            aces,
            current_principal_href=(
                ctx.caller_principal.principal_path if ctx.caller_principal else None
            ),
            principal_groups=ctx.caller_groups,
            owner_href=ctx.owner_href,
            resource_href=ctx.href,
            supported_privileges=ctx.supported_privileges,
        )
    )


def _is_prop_allowed(
    spec: PropertySpec | None,
    granted: set[PropertyTag] | None,
    ctx: WebDavResourceTarget,
    *,
    caller_known: bool,
) -> tuple[bool, set[PropertyTag] | None]:
    if not ctx.acl_enabled or spec is None or spec.read_privilege == _READ_PRIV:
        return True, granted
    if granted is None:
        granted = _granted_privileges(ctx, caller_known=caller_known)
    return spec.read_privilege in granted, granted


def resolve_single_prop(
    ctx: WebDavResourceTarget,
    tag: PropertyTag,
    specs: Mapping[PropertyTag, PropertySpec],
) -> BasePropertyValue | None:
    """Resolve one property tag against live resolvers or stored dead properties."""
    spec = specs.get(tag)
    if spec is not None and spec.resolver is not None:
        val = spec.resolver(ctx)
        if val is not None:
            return val
    if ctx.custom_properties and tag in ctx.custom_properties:
        return ctx.custom_properties[tag]
    return None


def _collect_props(
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
    names_only: bool,
) -> dict[PropertyTag, PropertyValue]:
    """Collect permitted live + dead properties for `propname` (`names_only=True`) or `allprop`."""
    collected: dict[PropertyTag, PropertyValue] = {}
    granted: set[PropertyTag] | None = None
    for tag, spec in specs.items():
        if spec.resolver is None or (not names_only and not spec.include_in_allprop):
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed and (val := spec.resolver(ctx)) is not None:
            collected[tag] = SpecialPropertyValue.NAME_ONLY if names_only else val
    for tag, custom_val in (ctx.custom_properties or {}).items():
        if tag in collected:
            continue
        spec = specs.get(tag)
        if not names_only and spec is not None and not spec.include_in_allprop:
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if allowed:
            collected[tag] = (
                SpecialPropertyValue.NAME_ONLY if names_only else custom_val
            )
    return collected


def _resolve_all_props(
    ctx: WebDavResourceTarget,
    include_props: Sequence[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> tuple[
    dict[PropertyTag, PropertyValue],
    dict[PropertyTag, PropertyValue | None],
    dict[PropertyTag, PropertyValue | None],
]:
    ok_props = _collect_props(ctx, specs, caller_known=caller_known, names_only=False)
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    granted: set[PropertyTag] | None = None
    for tag in include_props:
        if tag in ok_props:
            continue
        allowed, granted = _is_prop_allowed(
            specs.get(tag), granted, ctx, caller_known=caller_known
        )
        if not allowed:
            forbidden_props[tag] = None
            continue
        val = resolve_single_prop(ctx, tag, specs)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return ok_props, forbidden_props, err_props


def build_propstat_blocks(
    ok_props: Mapping[PropertyTag, PropertyValue | None],
    forbidden_props: Mapping[PropertyTag, PropertyValue | None],
    err_props: Mapping[PropertyTag, PropertyValue | None],
    *,
    empty_200: bool = False,
) -> list[PropstatBlock]:
    """Assemble RFC 4918 propstat blocks, optionally emitting an empty 200 block."""
    blocks: list[PropstatBlock] = []
    if ok_props or (empty_200 and not forbidden_props and not err_props):
        blocks.append(PropstatBlock(status_code=200, properties=ok_props))
    if forbidden_props:
        blocks.append(PropstatBlock(status_code=403, properties=forbidden_props))
    if err_props:
        blocks.append(PropstatBlock(status_code=404, properties=err_props))
    return blocks


def evaluate_target(
    ctx: WebDavResourceTarget,
    request: PropfindRequest,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    caller_known: bool,
) -> WebDavResourceStatus:
    """Evaluate a `PropfindRequest` against `ctx`, returning status-grouped propstats."""
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    ok_props: Mapping[PropertyTag, PropertyValue | None]
    if request.mode == PropfindMode.PROPNAME:
        ok_props = _collect_props(
            ctx, specs, caller_known=caller_known, names_only=True
        )
    elif request.mode == PropfindMode.ALLPROP:
        ok_props, forbidden_props, err_props = _resolve_all_props(
            ctx, request.props, specs, caller_known=caller_known
        )
    else:
        found: dict[PropertyTag, PropertyValue] = {}
        for tag in request.props:
            val = resolve_single_prop(ctx, tag, specs)
            if val is not None:
                found[tag] = val
            else:
                err_props[tag] = None
        ok_props = found
    return WebDavResourceStatus(
        href=ctx.href,
        propstats=build_propstat_blocks(ok_props, forbidden_props, err_props),
    )


def evaluate_resource_properties(
    ctx: WebDavResourceTarget,
    requested_props: Sequence[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    granted: set[PropertyTag] | None = None,
    overrides: Mapping[PropertyTag, PropertyValue] | None = None,
    caller_known: bool | None = None,
    empty_200: bool = False,
) -> WebDavResourceStatus:
    """Evaluate deduplicated explicit properties on `ctx`, enforcing ACL grants if supplied."""
    ok_props: dict[PropertyTag, PropertyValue] = {}
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    lazy_granted: set[PropertyTag] | None = None
    for tag in dict.fromkeys(requested_props):
        if granted is not None:
            if (
                ctx.acl_enabled
                and required_privilege_for_prop(tag, specs) not in granted
            ):
                forbidden_props[tag] = None
                continue
        elif caller_known is not None:
            allowed, lazy_granted = _is_prop_allowed(
                specs.get(tag), lazy_granted, ctx, caller_known=caller_known
            )
            if not allowed:
                forbidden_props[tag] = None
                continue
        if overrides is not None and tag in overrides:
            ok_props[tag] = overrides[tag]
            continue
        val = resolve_single_prop(ctx, tag, specs)
        if val is not None:
            ok_props[tag] = val
        else:
            err_props[tag] = None
    return WebDavResourceStatus(
        href=ctx.href,
        propstats=build_propstat_blocks(
            ok_props, forbidden_props, err_props, empty_200=empty_200
        ),
    )
