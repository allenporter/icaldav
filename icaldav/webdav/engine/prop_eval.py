"""Pure WebDAV property evaluation helpers (PROPFIND and explicit projections)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING

from icaldav.webdav.engine.acl import flatten_non_abstract_privileges
from icaldav.webdav.engine.models import (
    BasePropertyValue,
    PropertyValue,
    PropfindMode,
    PropfindRequest,
    PropstatBlock,
    SpecialPropertyValue,
    WebDavResourceStatus,
)
from icaldav.webdav.engine.property_specs import evaluate_target_privileges
from icaldav.webdav.protocol import DAV, DavPrivilege, DavProp
from icaldav.webdav.store.types import PropertyTag

if TYPE_CHECKING:
    from icaldav.webdav.engine.property_specs import PropertySpec, WebDavResourceTarget

_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)
_SUPPORTED_LIVE_PROPERTY_SET_TAG = PropertyTag(DAV, DavProp.SUPPORTED_LIVE_PROPERTY_SET)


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
    return set(evaluate_target_privileges(ctx))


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


def _compute_supported_live_property_set(
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
) -> list[PropertyTag]:
    """Return live property tags supported on `ctx` (RFC 3253 §3.1.4 / RFC 5995 §3.2.1)."""
    return [
        prop_tag
        for prop_tag, spec in specs.items()
        if prop_tag == _SUPPORTED_LIVE_PROPERTY_SET_TAG
        or (spec.resolver is not None and spec.resolver(ctx) is not None)
    ]


def resolve_single_prop(
    ctx: WebDavResourceTarget,
    tag: PropertyTag,
    specs: Mapping[PropertyTag, PropertySpec],
) -> BasePropertyValue | None:
    """Resolve one property tag against live resolvers or stored dead properties."""
    if tag == _SUPPORTED_LIVE_PROPERTY_SET_TAG and tag in specs:
        return _compute_supported_live_property_set(ctx, specs)
    spec = specs.get(tag)
    if spec is not None and spec.resolver is not None:
        val = spec.resolver(ctx)
        if val is not None:
            return val
    if ctx.custom_properties and tag in ctx.custom_properties:
        return ctx.custom_properties[tag]
    return None


def _resolve_live_spec_value(
    ctx: WebDavResourceTarget,
    tag: PropertyTag,
    spec: PropertySpec,
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    names_only: bool,
) -> PropertyValue | None:
    if tag == _SUPPORTED_LIVE_PROPERTY_SET_TAG:
        return (
            SpecialPropertyValue.NAME_ONLY
            if names_only
            else _compute_supported_live_property_set(ctx, specs)
        )
    if spec.resolver is None:
        return None
    val = spec.resolver(ctx)
    if val is None:
        return None
    return SpecialPropertyValue.NAME_ONLY if names_only else val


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
        if not names_only and not spec.include_in_allprop:
            continue
        allowed, granted = _is_prop_allowed(
            spec, granted, ctx, caller_known=caller_known
        )
        if (
            allowed
            and (
                val := _resolve_live_spec_value(
                    ctx, tag, spec, specs, names_only=names_only
                )
            )
            is not None
        ):
            collected[tag] = val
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


def _check_tag_allowed(
    tag: PropertyTag,
    ctx: WebDavResourceTarget,
    specs: Mapping[PropertyTag, PropertySpec],
    granted: set[PropertyTag] | None,
    lazy_granted: set[PropertyTag] | None,
    caller_known: bool | None,
) -> tuple[bool, set[PropertyTag] | None]:
    if granted is not None:
        return (
            not ctx.acl_enabled or required_privilege_for_prop(tag, specs) in granted
        ), lazy_granted
    if caller_known is not None:
        return _is_prop_allowed(
            specs.get(tag), lazy_granted, ctx, caller_known=caller_known
        )
    return True, lazy_granted


def _project_requested_props(
    ctx: WebDavResourceTarget,
    tags: Iterable[PropertyTag],
    specs: Mapping[PropertyTag, PropertySpec],
    *,
    initial_ok: Mapping[PropertyTag, PropertyValue] | None = None,
    granted: set[PropertyTag] | None = None,
    caller_known: bool | None = None,
    overrides: Mapping[PropertyTag, PropertyValue] | None = None,
) -> tuple[
    dict[PropertyTag, PropertyValue],
    dict[PropertyTag, PropertyValue | None],
    dict[PropertyTag, PropertyValue | None],
]:
    """Resolve `tags`, returning `(ok_props, forbidden_props, err_props)`."""
    ok_props: dict[PropertyTag, PropertyValue] = (
        dict(initial_ok) if initial_ok is not None else {}
    )
    forbidden_props: dict[PropertyTag, PropertyValue | None] = {}
    err_props: dict[PropertyTag, PropertyValue | None] = {}
    lazy_granted: set[PropertyTag] | None = None
    for tag in tags:
        if tag in ok_props:
            continue
        allowed, lazy_granted = _check_tag_allowed(
            tag, ctx, specs, granted, lazy_granted, caller_known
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
    if request.mode == PropfindMode.PROPNAME:
        ok_props = _collect_props(
            ctx, specs, caller_known=caller_known, names_only=True
        )
        return WebDavResourceStatus(
            href=ctx.href, propstats=build_propstat_blocks(ok_props, {}, {})
        )
    if request.mode == PropfindMode.ALLPROP:
        ok_props, forbidden_props, err_props = _project_requested_props(
            ctx,
            request.props,
            specs,
            initial_ok=_collect_props(
                ctx, specs, caller_known=caller_known, names_only=False
            ),
            caller_known=caller_known,
        )
    else:
        ok_props, forbidden_props, err_props = _project_requested_props(
            ctx, request.props, specs
        )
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
    ok_props, forbidden_props, err_props = _project_requested_props(
        ctx,
        dict.fromkeys(requested_props),
        specs,
        granted=granted,
        caller_known=caller_known,
        overrides=overrides,
    )
    return WebDavResourceStatus(
        href=ctx.href,
        propstats=build_propstat_blocks(
            ok_props, forbidden_props, err_props, empty_200=empty_200
        ),
    )
