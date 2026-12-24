"""Shared RFC 4918 §10.4 `If` header evaluation and write-lock enforcement helpers."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import unquote

from aiohttp import web

from icaldav.engine.if_header import (
    ParsedIfHeader,
    ResourceState,
    parse_if_header,
)
from icaldav.engine.if_header import evaluate_if_header as _evaluate_parsed_if
from icaldav.engine.lock import check_write_locks
from icaldav.server.access import check_privileges, current_user
from icaldav.server.context import ServerContext
from icaldav.server.http import DavHttpError, validate_same_origin_url
from icaldav.store.types import (
    CollectionPath,
    LocalStore,
    LockRecord,
    PropertyTag,
    ResourcePath,
    _canonicalize_path,
)
from icaldav.xml.codec import format_etag
from icaldav.xml.error import build_lock_token_submitted_xml
from icaldav.xml.namespaces import DAV, DavPrivilege

MAX_IF_RESOURCE_TAGS = 32
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _norm_decoded_path(raw: str) -> str:
    return _canonicalize_path(raw) or "/"


def _norm_raw_tag_path(raw_path: str) -> str:
    # Match aiohttp's single decode followed by ResourcePath/CollectionPath yarl normalization.
    return _canonicalize_path(unquote(raw_path)) or "/"


def _acl_href(norm_path: str) -> str:
    if norm_path == "/":
        return "/"
    if norm_path == "/principals" or norm_path.startswith("/principals/"):
        return f"{norm_path}/"
    parts = norm_path.lstrip("/").split("/")
    return f"{norm_path}/" if len(parts) == 1 else norm_path


def _resolve_tag_paths(request: web.Request, parsed: ParsedIfHeader) -> dict[str, str]:
    tag_paths: dict[str, str] = {}
    for clause in parsed.clauses:
        raw_tag = clause.resource_tag
        if raw_tag is None or raw_tag in tag_paths:
            continue
        try:
            split = validate_same_origin_url(request, raw_tag)
        except DavHttpError as err:
            if err.status == 502:
                raise DavHttpError(
                    400, "Bad Request: Cross-origin Resource-Tag rejected"
                ) from err
            raise
        tag_paths[raw_tag] = _norm_raw_tag_path(split.path)
        if len(tag_paths) > MAX_IF_RESOURCE_TAGS:
            raise DavHttpError(
                400,
                f"Bad Request: Too many Resource-Tags in If header (max {MAX_IF_RESOURCE_TAGS})",
            )
    return tag_paths


async def _load_resource_state(ctx: ServerContext, norm_path: str) -> ResourceState:
    exists = False
    etag: str | None = None
    if norm_path == "/":
        exists = True
    elif norm_path == "/principals":
        exists = False
    elif norm_path.startswith("/principals/"):
        exists = (
            await ctx.principal_store.get_principal_by_path(f"{norm_path}/") is not None
        )
    else:
        parts = norm_path.lstrip("/").split("/")
        if len(parts) == 1:
            exists = await ctx.store.collection_exists(CollectionPath(path=norm_path))
        elif len(parts) == 2:
            res = await ctx.store.get_resource(ResourcePath(path=norm_path))
            if res is not None:
                exists = True
                etag = format_etag(res.etag)
    if not exists:
        return ResourceState(exists=False, etag=None, lock_tokens=frozenset())
    locks = await ctx.store.get_locks_in_scope(norm_path)
    return ResourceState(
        exists=True,
        etag=etag,
        lock_tokens=frozenset(lock.token for lock in locks),
    )


async def evaluate_if_header(
    request: web.Request,
    ctx: ServerContext,
    request_path: str,
    *,
    authorized_paths: Sequence[str],
) -> ParsedIfHeader | None:
    """Parse and evaluate an optional WebDAV `If` header (RFC 4918 §10.4).

    Raises `DavHttpError(400)` for malformed, duplicate, mixed, or invalid
    Resource-Tag headers, `DavHttpError(403)` when a foreign Resource-Tag lacks
    `DAV:read`, and `DavHttpError(412)` when all condition lists evaluate false.
    """
    try:
        parsed = parse_if_header(request.headers.getall("If", []))
    except ValueError as err:
        raise DavHttpError(400, f"Bad Request: {err}") from err
    if parsed is None:
        return None

    request_norm = _norm_decoded_path(request_path)
    auth_norms = {_norm_decoded_path(path) for path in authorized_paths}
    tag_paths = _resolve_tag_paths(request, parsed)

    foreign_checks = [
        (_acl_href(tag_norm), _READ_PRIV)
        for tag_norm in dict.fromkeys(tag_paths.values())
        if tag_norm not in auth_norms
    ]
    if foreign_checks:
        await check_privileges(request, ctx, foreign_checks)

    referenced: set[str] = set(tag_paths.values())
    if any(clause.resource_tag is None for clause in parsed.clauses):
        referenced.add(request_norm)
    states = {path: await _load_resource_state(ctx, path) for path in referenced}

    if not _evaluate_parsed_if(parsed, request_norm, tag_paths, states):
        raise DavHttpError(412, "Precondition Failed: If header condition not met")
    return parsed


async def collect_locks_for_paths(
    store: LocalStore,
    scope_paths: Sequence[str],
    *,
    subtree_paths: Sequence[str] = (),
) -> list[LockRecord]:
    """Collect active locks covering `scope_paths` and rooted beneath `subtree_paths`."""
    by_token: dict[str, LockRecord] = {}
    for path in scope_paths:
        for lock in await store.get_locks_in_scope(path):
            by_token[lock.token] = lock
    for path in subtree_paths:
        for lock in await store.get_locks_in_subtree(path):
            by_token[lock.token] = lock
    return list(by_token.values())


def enforce_write_locks(
    request: web.Request,
    required_locks: Sequence[LockRecord],
    parsed_if: ParsedIfHeader | None,
) -> None:
    """Enforce token submission and lock-creator identity for `required_locks`."""
    if not required_locks:
        return
    submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
    missing, non_creator = check_write_locks(
        required_locks, submitted, current_user(request)
    )
    if missing:
        raise DavHttpError(
            423,
            body=build_lock_token_submitted_xml(missing),
            content_type="application/xml",
        )
    if non_creator:
        raise DavHttpError(403, "Forbidden: Only the lock creator may use this lock")
