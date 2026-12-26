"""Shared RFC 6578 sync-collection pagination helpers."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence
from typing import Protocol

from icaldav.webdav.client.exceptions import WebDavError, WebDavResponseTooLargeError
from icaldav.webdav.store.types import ResourcePath

MAX_SYNC_PAGES = 10_000
"""Upper bound on 507-paginated sync-collection requests in auto_paginate mode."""

MAX_SYNC_ITEMS = 100_000
"""Upper bound on cumulative unique items accumulated across paginated sync-collection pages."""


class _SyncItem(Protocol):
    @property
    def normalized_href(self) -> str: ...


class _SyncPage[ItemT: _SyncItem](Protocol):
    @property
    def resources(self) -> Sequence[ItemT]: ...
    @property
    def sync_token(self) -> str | None: ...
    @property
    def has_more(self) -> bool: ...
    @property
    def deleted_hrefs(self) -> Sequence[str]: ...


def _merge_sync_page[ItemT: _SyncItem](
    page: _SyncPage[ItemT],
    changed_by_path: dict[str, ItemT],
    deleted_by_path: dict[str, str],
) -> None:
    """Fold one sync-collection page into canonical change/delete maps (last-wins).

    Within a single page, a deletion overrides a change for the same member URL
    because sync pages separate `resources` and `deleted_hrefs`.
    """
    for item in page.resources:
        key = item.normalized_href
        deleted_by_path.pop(key, None)
        changed_by_path[key] = item
    for href in page.deleted_hrefs:
        key = ResourcePath.parse(href).canonical
        changed_by_path.pop(key, None)
        deleted_by_path[key] = href


async def paginate_sync_collection[ItemT: _SyncItem](
    fetch_page: Callable[[str], Awaitable[_SyncPage[ItemT]]],
    sync_token: str | None,
) -> tuple[list[ItemT], str | None, list[str]]:
    """Follow RFC 6578 §3.6 507-truncated sync-collection pages until complete.

    Returns `(resources, final_sync_token, deleted_hrefs)` reconciled across pages
    by canonical resource path (last page wins).
    """
    changed_by_path: dict[str, ItemT] = {}
    deleted_by_path: dict[str, str] = {}
    current_token = (sync_token or "").strip()
    seen_tokens: set[str] = {current_token} if current_token else set()

    for _ in range(MAX_SYNC_PAGES):
        page = await fetch_page(current_token)
        _merge_sync_page(page, changed_by_path, deleted_by_path)
        if len(changed_by_path) + len(deleted_by_path) > MAX_SYNC_ITEMS:
            raise WebDavResponseTooLargeError(
                f"sync-collection pagination exceeded max items ({MAX_SYNC_ITEMS})"
            )

        if not page.has_more:
            return (
                list(changed_by_path.values()),
                page.sync_token,
                list(deleted_by_path.values()),
            )

        next_token = (page.sync_token or "").strip()
        if not next_token or next_token in seen_tokens:
            raise WebDavError(
                "Truncated sync-collection response did not return a new sync token"
            )

        seen_tokens.add(next_token)
        current_token = next_token

    raise WebDavError(
        f"sync-collection pagination exceeded max pages ({MAX_SYNC_PAGES})"
    )
