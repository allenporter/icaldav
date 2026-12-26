"""Shared RFC 4918 §10.4 `If` header evaluation and write-lock enforcement."""

from __future__ import annotations

from collections.abc import Sequence

from aiohttp import web

from icaldav.webdav.engine.if_header import (
    ParsedIfHeader,
    ResourceState,
    parse_if_header,
)
from icaldav.webdav.engine.if_header import evaluate_if_header as _evaluate_parsed_if
from icaldav.webdav.engine.lock import check_write_locks
from icaldav.webdav.engine.paths import strip_base_path_segments
from icaldav.webdav.protocol import (
    DAV,
    DavPrivilege,
    HttpHeader,
    MediaType,
    decode_wire_path_segments,
    format_etag,
)
from icaldav.webdav.server.access import (
    check_privileges,
    current_user,
    has_any_privilege,
)
from icaldav.webdav.server.context import WebDavContext
from icaldav.webdav.server.http import DavHttpError, validate_same_origin_url
from icaldav.webdav.store.types import (
    CollectionPath,
    LockRecord,
    PropertyTag,
    ResourcePath,
)
from icaldav.webdav.xml.error import build_lock_token_submitted_xml

MAX_IF_RESOURCE_TAGS = 32
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _norm_decoded_path(raw: str) -> str:
    stripped = raw.strip()
    if not stripped.startswith("/"):
        stripped = f"/{stripped}"
    return stripped.rstrip("/") or "/"


def _acl_href(norm_path: str, *, trailing_slash: bool) -> str:
    if norm_path == "/":
        return "/"
    return f"{norm_path}/" if trailing_slash else norm_path


def _resolve_tag_paths(
    request: web.Request,
    parsed: ParsedIfHeader,
    base_path: str,
) -> tuple[dict[str, str], dict[str, str]]:
    tag_paths: dict[str, str] = {}
    tag_acl_hrefs: dict[str, str] = {}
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
        decoded = decode_wire_path_segments(split.path, allow_empty=True)
        if decoded is None:
            raise DavHttpError(400, "Bad Request: Invalid Resource-Tag path")
        stripped = strip_base_path_segments(decoded, base_path)
        if stripped is None:
            raise DavHttpError(400, "Bad Request: Cross-prefix Resource-Tag rejected")
        norm_path = f"/{'/'.join(stripped)}" if stripped else "/"
        tag_paths[raw_tag] = norm_path
        tag_acl_hrefs[norm_path] = _acl_href(
            norm_path, trailing_slash=split.path.endswith("/")
        )
        if len(tag_paths) > MAX_IF_RESOURCE_TAGS:
            raise DavHttpError(
                400,
                f"Bad Request: Too many Resource-Tags in If header (max {MAX_IF_RESOURCE_TAGS})",
            )
    return tag_paths, tag_acl_hrefs


async def _resolve_target_state(
    request: web.Request,
    ctx: WebDavContext,
    norm_path: str,
    *,
    read_authorized: frozenset[str],
) -> tuple[bool, str | None, str | None]:
    if ctx.principal_store is not None and norm_path.startswith("/principals/"):
        principal = await ctx.principal_store.get_principal_by_path(f"{norm_path}/")
        return principal is not None, None, None
    if ctx.principal_store is not None and norm_path == "/principals":
        return True, None, None
    coll_meta = await ctx.store.get_collection_meta(CollectionPath(path=norm_path))
    if coll_meta is not None:
        sync_token: str | None = None
        if ctx.sync_store is not None:
            can_read = norm_path in read_authorized or await has_any_privilege(
                request, ctx, f"{norm_path.rstrip('/')}/", (_READ_PRIV,)
            )
            if can_read:
                sync_token = await ctx.sync_store.get_sync_token(coll_meta.path)
        etag = format_etag(coll_meta.etag) if coll_meta.etag is not None else None
        return True, etag, sync_token
    if norm_path != "/":
        res_meta = await ctx.store.get_resource_meta(ResourcePath(path=norm_path))
        if res_meta is not None:
            return True, format_etag(res_meta.etag), None
    return False, None, None


async def _load_resource_state(
    request: web.Request,
    ctx: WebDavContext,
    norm_path: str,
    *,
    read_authorized: frozenset[str],
) -> ResourceState:
    exists, etag, sync_token = await _resolve_target_state(
        request, ctx, norm_path, read_authorized=read_authorized
    )
    if not exists:
        return ResourceState(exists=False, etag=None, state_tokens=frozenset())
    state_tokens: set[str] = set()
    if ctx.lock_store is not None:
        locks = await ctx.lock_store.get_locks_in_scope(norm_path)
        state_tokens.update(lock.token for lock in locks)
    if sync_token is not None:
        state_tokens.add(sync_token)
    return ResourceState(
        exists=True,
        etag=etag,
        state_tokens=frozenset(state_tokens),
    )


async def evaluate_if_header(
    request: web.Request,
    ctx: WebDavContext,
    request_path: str,
    *,
    authorized_paths: Sequence[str],
) -> ParsedIfHeader | None:
    """Parse and evaluate an optional RFC 4918 §10.4 `If` request header."""
    try:
        parsed = parse_if_header(request.headers.getall(HttpHeader.IF, []))
    except ValueError as err:
        raise DavHttpError(400, f"Bad Request: {err}") from err
    if parsed is None:
        return None

    request_norm = _norm_decoded_path(request_path)
    auth_norms = {_norm_decoded_path(path) for path in authorized_paths}
    tag_paths, tag_acl_hrefs = _resolve_tag_paths(request, parsed, ctx.base_path)

    foreign_norms = list(
        dict.fromkeys(
            tag_norm for tag_norm in tag_paths.values() if tag_norm not in auth_norms
        )
    )
    has_untagged = any(clause.resource_tag is None for clause in parsed.clauses)
    priv_checks = [(tag_acl_hrefs[tag_norm], _READ_PRIV) for tag_norm in foreign_norms]
    checked_read = set(foreign_norms)
    if (
        has_untagged
        and request_norm not in auth_norms
        and request_norm not in checked_read
    ):
        priv_checks.append(
            (
                _acl_href(request_norm, trailing_slash=request_path.endswith("/")),
                _READ_PRIV,
            )
        )
        checked_read.add(request_norm)
    if priv_checks:
        await check_privileges(request, ctx, priv_checks)
    read_authorized = frozenset(checked_read)

    referenced: set[str] = set(tag_paths.values())
    if has_untagged:
        referenced.add(request_norm)
    states = {
        path: await _load_resource_state(
            request, ctx, path, read_authorized=read_authorized
        )
        for path in referenced
    }
    if not _evaluate_parsed_if(parsed, request_norm, tag_paths, states):
        raise DavHttpError(412, "Precondition Failed: If header condition not met")
    return parsed


async def collect_locks_for_paths(
    ctx: WebDavContext,
    scope_paths: Sequence[str],
    *,
    subtree_paths: Sequence[str] = (),
) -> list[LockRecord]:
    """Collect active locks covering `scope_paths` and rooted beneath `subtree_paths`."""
    if ctx.lock_store is None:
        return []
    by_token: dict[str, LockRecord] = {}
    for path in scope_paths:
        for lock in await ctx.lock_store.get_locks_in_scope(path):
            by_token[lock.token] = lock
    for path in subtree_paths:
        for lock in await ctx.lock_store.get_locks_in_subtree(path):
            by_token[lock.token] = lock
    return list(by_token.values())


def enforce_write_locks(
    request: web.Request,
    ctx: WebDavContext,
    required_locks: Sequence[LockRecord],
    parsed_if: ParsedIfHeader | None,
) -> None:
    """Enforce lock-token submission and lock-creator identity for `required_locks`."""
    if not required_locks:
        return
    submitted = parsed_if.submitted_tokens if parsed_if is not None else frozenset()
    missing, non_creator = check_write_locks(
        required_locks,
        submitted,
        current_user(request),
        allow_anonymous_creator=(ctx.acl_store is None),
    )
    if missing:
        raise DavHttpError(
            423,
            body=build_lock_token_submitted_xml(missing, base_path=ctx.base_path),
            content_type=MediaType.XML,
        )
    if non_creator:
        raise DavHttpError(403, "Forbidden: Only the lock creator may use this lock")
