"""Shared RFC 6578 sync-collection pagination helpers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from icaldav.webdav.client.exceptions import WebDavError, WebDavResponseTooLargeError
from icaldav.webdav.store.types import ResourcePath
from icaldav.webdav.xml.sync import WebDavSyncItem, WebDavSyncPage

MAX_SYNC_PAGES = 10_000
"""Upper bound on 507-paginated sync-collection requests in auto_paginate mode."""

MAX_SYNC_ITEMS = 100_000
"""Upper bound on cumulative unique items accumulated across paginated sync-collection pages."""


async def paginate_sync_collection(
    fetch_page: Callable[[str], Awaitable[WebDavSyncPage]],
    sync_token: str | None,
) -> WebDavSyncPage:
    """Follow RFC 6578 §3.6 507-truncated sync-collection pages until complete."""
    changed_by_path: dict[str, WebDavSyncItem] = {}
    deleted_by_path: dict[str, str] = {}
    current_token = (sync_token or "").strip()
    seen_tokens: set[str] = {current_token} if current_token else set()

    for _ in range(MAX_SYNC_PAGES):
        page = await fetch_page(current_token)
        for item in page.resources:
            key = item.normalized_href
            deleted_by_path.pop(key, None)
            changed_by_path[key] = item
        for href in page.deleted_hrefs:
            key = ResourcePath.parse(href).canonical
            changed_by_path.pop(key, None)
            deleted_by_path[key] = href
        if len(changed_by_path) + len(deleted_by_path) > MAX_SYNC_ITEMS:
            raise WebDavResponseTooLargeError(
                f"sync-collection pagination exceeded max items ({MAX_SYNC_ITEMS})"
            )
        if not page.has_more:
            return WebDavSyncPage(
                resources=list(changed_by_path.values()),
                sync_token=page.sync_token,
                has_more=False,
                deleted_hrefs=list(deleted_by_path.values()),
            )
        next_token = (page.sync_token or "").strip()
        if not next_token or next_token in seen_tokens:
            raise WebDavError(
                "Truncated sync-collection response did not return a new sync token"
            )
        seen_tokens.add(next_token)
        current_token = next_token

    raise WebDavResponseTooLargeError(
        f"sync-collection pagination exceeded max pages ({MAX_SYNC_PAGES})"
    )
