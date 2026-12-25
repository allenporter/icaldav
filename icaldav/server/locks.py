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
from icaldav.server.access import check_privileges, current_user, has_any_privilege
from icaldav.server.context import ServerContext
from icaldav.server.http import DavHttpError, validate_same_origin_url
from icaldav.store.types import (
    CollectionKind,
    CollectionPath,
    LocalStore,
    LockRecord,
    PropertyTag,
    ResourcePath,
)
from icaldav.xml.codec import format_etag
from icaldav.xml.error import build_lock_token_submitted_xml
from icaldav.xml.namespaces import DAV, DavPrivilege

MAX_IF_RESOURCE_TAGS = 32
_READ_PRIV = PropertyTag(DAV, DavPrivilege.READ)


def _norm_decoded_path(raw: str) -> str:
    stripped = raw.strip()
    if not stripped.startswith("/"):
        stripped = f"/{stripped}"
    return stripped.rstrip("/") or "/"


def _norm_raw_tag_path(raw_path: str) -> str:
    """Single-decode a validated Resource-Tag path without `yarl.URL` mangling."""
    return _norm_decoded_path(unquote(raw_path))


def _acl_href(norm_path: str, *, trailing_slash: bool) -> str:
    """Derive the `<D:need-privileges>` href purely from tag syntax (never store existence)."""
    if norm_path == "/":
        return "/"
    if norm_path == "/principals" or norm_path.startswith("/principals/"):
        return f"{norm_path}/"
    return f"{norm_path}/" if trailing_slash else norm_path


def _resolve_tag_paths(
    request: web.Request, parsed: ParsedIfHeader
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
        norm_path = _norm_raw_tag_path(split.path)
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


async def _load_collection_metadata(
    request: web.Request,
    ctx: ServerContext,
    norm_path: str,
    kind: CollectionKind,
    *,
    read_authorized: frozenset[str],
) -> tuple[bool, str | None]:
    """Return `(exists, sync_token)` for an existing collection path."""
    coll = CollectionPath(path=norm_path)
    # Only calendar collections define DAV:sync-token (RFC 6578 §4);
    # gate lookup on DAV:read so untagged writes cannot oracle it.
    if kind != CollectionKind.CALENDAR:
        return True, None
    can_read = norm_path in read_authorized or await has_any_privilege(
        request, ctx, f"{norm_path}/", (_READ_PRIV,)
    )
    return True, (await ctx.store.get_sync_token(coll) if can_read else None)


async def _resolve_target_state(
    request: web.Request,
    ctx: ServerContext,
    norm_path: str,
    *,
    read_authorized: frozenset[str],
) -> tuple[bool, str | None, str | None]:
    """Return `(exists, etag, sync_token)` for `norm_path`."""
    if norm_path == "/":
        return True, None, None
    if norm_path.startswith("/principals/"):
        principal = await ctx.principal_store.get_principal_by_path(f"{norm_path}/")
        return principal is not None, None, None
    if norm_path == "/principals":
        return False, None, None
    kind = await ctx.store.get_collection_kind(CollectionPath(path=norm_path))
    if kind is not None:
        exists, sync_token = await _load_collection_metadata(
            request, ctx, norm_path, kind, read_authorized=read_authorized
        )
        return exists, None, sync_token
    parts = norm_path.lstrip("/").split("/")
    if len(parts) >= 2:
        res = await ctx.store.get_resource(ResourcePath(path=norm_path))
        if res is not None:
            return True, format_etag(res.etag), None
    return False, None, None


async def _load_resource_state(
    request: web.Request,
    ctx: ServerContext,
    norm_path: str,
    *,
    read_authorized: frozenset[str],
) -> ResourceState:
    exists, etag, sync_token = await _resolve_target_state(
        request, ctx, norm_path, read_authorized=read_authorized
    )
    if not exists:
        return ResourceState(exists=False, etag=None, state_tokens=frozenset())
    locks = await ctx.store.get_locks_in_scope(norm_path)
    state_tokens = {lock.token for lock in locks}
    if sync_token is not None:
        state_tokens.add(sync_token)
    return ResourceState(
        exists=True,
        etag=etag,
        state_tokens=frozenset(state_tokens),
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
    tag_paths, tag_acl_hrefs = _resolve_tag_paths(request, parsed)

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
        req_acl_href = _acl_href(
            request_norm, trailing_slash=request_path.endswith("/")
        )
        priv_checks.append((req_acl_href, _READ_PRIV))
        checked_read.add(request_norm)
    if priv_checks:
        await check_privileges(request, ctx, priv_checks)
    read_authorized = frozenset(checked_read)

    referenced: set[str] = set(tag_paths.values())
    if any(clause.resource_tag is None for clause in parsed.clauses):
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
