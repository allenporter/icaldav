"""Shared conditional PUT/DELETE, 412 conflict translation, and split-commit helpers."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from aiohttp import ClientResponseError
from ical.event import Event
from ical.journal import Journal
from ical.timezone import Timezone
from ical.todo import Todo

from icaldav.client.client import CalDavClient
from icaldav.client.exceptions import (
    CalDavAuthError,
    CalDavError,
    CalDavPreconditionError,
)
from icaldav.client.resources import (
    EditPlan,
    MutableComponentType,
    is_weak_etag,
    parse_resource_components,
    require_non_empty_etag,
    select_component,
)
from icaldav.protocol import ICalComponent
from icaldav.webdav.protocol import HttpMethod

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class CommittedResource[T: (Event, Todo, Journal)]:
    """Committed server state for a single calendar resource."""

    url: str
    etag: str
    ics_data: str
    item: T


@dataclass(frozen=True)
class CommitResult[T: (Event, Todo, Journal)]:
    """Committed server state for a single-resource or `THIS_AND_FUTURE` split edit."""

    primary: CommittedResource[T]
    split: CommittedResource[T] | None = None


def precondition_412_error(err: ClientResponseError) -> CalDavPreconditionError:
    """Build a `CalDavPreconditionError` preserving the final URL from a bare HTTP 412."""
    url = str(err.request_info.real_url)
    message = (
        f"Precondition failed for {url} (HTTP 412): {err.message}"
        if err.message
        else f"Precondition failed for {url} (HTTP 412)"
    )
    return CalDavPreconditionError(url=url, status=412, message=message)


def _require_strong_etag(etag: str, *, context: str) -> str:
    """Require a non-empty strong ETag per RFC 4791 §5.3.4."""
    clean_etag = require_non_empty_etag(etag, context=context)
    if is_weak_etag(clean_etag):
        raise CalDavError(
            f"Server returned weak ETag {clean_etag!r} for {context}; "
            "RFC 4791 §5.3.4 requires a strong ETag"
        )
    return clean_etag


def _can_safely_rollback(client: CalDavClient, err: Exception) -> bool:
    """Return True only when `err` proves the original PUT did not commit."""
    if not isinstance(
        err, (ClientResponseError, CalDavPreconditionError, CalDavAuthError)
    ) or not (400 <= err.status < 500):
        return False
    policy = client.webdav.retry_policy
    put_retried = (
        policy is not None
        and policy.max_retries > 0
        and HttpMethod.PUT in policy.retry_methods
    )
    return not put_retried


async def _rollback_split(
    client: CalDavClient, split_url: str, split_etag: str
) -> None:
    """Conditionally remove a newly created split resource after a definite original PUT rejection."""
    cleaned_etag = split_etag.strip()
    if not cleaned_etag or is_weak_etag(cleaned_etag):
        _LOGGER.warning(
            "Skipping rollback DELETE for split resource %s because server returned no strong ETag",
            split_url,
        )
        return
    try:
        await client.delete_resource(split_url, etag=cleaned_etag)
    except Exception:
        _LOGGER.debug(
            "Best-effort rollback DELETE failed for split resource %s",
            split_url,
            exc_info=True,
        )


async def put_with_conflict(
    client: CalDavClient,
    url: str,
    ics_data: str,
    *,
    etag: str | None = None,
    if_none_match: str | None = None,
    translate_412: bool,
    omit_standard_timezones: bool = False,
) -> str:
    """Execute conditional `PUT`, optionally translating bare HTTP 412 to `CalDavPreconditionError`."""
    try:
        if omit_standard_timezones:
            return await client.put_resource(
                url,
                ics_data,
                etag=etag,
                if_none_match=if_none_match,
                omit_standard_timezones=True,
            )
        return await client.put_resource(
            url, ics_data, etag=etag, if_none_match=if_none_match
        )
    except ClientResponseError as err:
        if translate_412 and err.status == 412:
            raise precondition_412_error(err) from err
        raise


async def delete_with_conflict(
    client: CalDavClient,
    url: str,
    *,
    etag: str,
) -> None:
    """Execute conditional `DELETE`, translating bare HTTP 412 to `CalDavPreconditionError`."""
    try:
        await client.delete_resource(url, etag=etag)
    except ClientResponseError as err:
        if err.status == 412:
            raise precondition_412_error(err) from err
        raise


async def fetch_strong_put_state(
    client: CalDavClient,
    component_type: ICalComponent,
    url: str,
    *,
    expected_uid: str,
    include_timezones: bool | None = None,
) -> tuple[str, str, list[Any], list[Timezone]]:
    """Fetch and validate authoritative `(ics_data, strong_etag, components, timezones)` per RFC 4791 §5.3.4."""
    fetched_ics, fetched_etag = (
        await client.get_resource(url, include_timezones=include_timezones)
        if include_timezones is not None
        else await client.get_resource(url)
    )
    strong_etag = _require_strong_etag(fetched_etag, context=url)
    components, timezones = parse_resource_components(
        fetched_ics, component_type, expected_uid=expected_uid
    )
    return fetched_ics, strong_etag, components, timezones


async def resolve_put_state[T: (Event, Todo, Journal)](
    client: CalDavClient,
    component_type: ICalComponent,
    url: str,
    submitted_ics: str,
    returned_etag: str,
    fallback_item: T,
    *,
    expected_uid: str,
    recurrence_id: str | None,
    include_timezones: bool | None = None,
) -> tuple[str, str, T]:
    """Return `(ics_data, strong_etag, item)`, fetching via `GET` if `PUT` lacked a strong ETag."""
    clean_etag = returned_etag.strip()
    if clean_etag and not is_weak_etag(clean_etag):
        return submitted_ics, clean_etag, fallback_item

    fetched_ics, strong_etag, components, timezones = await fetch_strong_put_state(
        client,
        component_type,
        url,
        expected_uid=expected_uid,
        include_timezones=include_timezones,
    )
    selected = select_component(
        components, recurrence_id=recurrence_id, timezones=timezones
    )
    return fetched_ics, strong_etag, selected if selected is not None else components[0]


async def commit_edit_plan[T: (Event, Todo, Journal)](
    client: CalDavClient,
    component_type: MutableComponentType,
    plan: EditPlan[T],
    orig_url: str,
    orig_etag: str,
    *,
    new_resource_url: Callable[[], str],
    refresh_split_on_non_strong: bool,
    translate_412: bool,
    omit_standard_timezones: bool = False,
    include_timezones: bool | None = None,
) -> CommitResult[T]:
    """Commit a single-resource or `THIS_AND_FUTURE` split `EditPlan` with safe rollback."""
    if plan.split is None:
        updated_etag = await put_with_conflict(
            client,
            orig_url,
            plan.primary.ics_data,
            etag=orig_etag,
            translate_412=translate_412,
            omit_standard_timezones=omit_standard_timezones,
        )
        return CommitResult(
            primary=CommittedResource(
                url=orig_url,
                etag=updated_etag,
                ics_data=plan.primary.ics_data,
                item=plan.primary.item,
            )
        )

    if is_weak_etag(orig_etag):
        raise CalDavError(
            f"Cannot safely split recurring series at {orig_url} with weak ETag {orig_etag!r}"
        )
    split_url = new_resource_url()
    split_etag = await put_with_conflict(
        client,
        split_url,
        plan.split.ics_data,
        if_none_match="*",
        translate_412=translate_412,
        omit_standard_timezones=omit_standard_timezones,
    )
    split_ics = plan.split.ics_data
    split_item = plan.split.item
    # Refresh weak/missing split ETags before the original PUT so definite-412 rollback can DELETE.
    if refresh_split_on_non_strong and (
        not split_etag.strip() or is_weak_etag(split_etag)
    ):
        split_ics, split_etag, split_item = await resolve_put_state(
            client,
            component_type,
            split_url,
            split_ics,
            split_etag,
            split_item,
            expected_uid=plan.split.uid,
            recurrence_id=None,
            include_timezones=include_timezones,
        )
    try:
        updated_orig_etag = await put_with_conflict(
            client,
            orig_url,
            plan.primary.ics_data,
            etag=orig_etag,
            translate_412=translate_412,
            omit_standard_timezones=omit_standard_timezones,
        )
    except Exception as err:
        if _can_safely_rollback(client, err):
            await _rollback_split(client, split_url, split_etag)
        else:
            _LOGGER.warning(
                "Keeping split resource %s because original PUT to %s failed ambiguously (%s)",
                split_url,
                orig_url,
                err,
            )
        raise
    return CommitResult(
        primary=CommittedResource(
            url=orig_url,
            etag=updated_orig_etag,
            ics_data=plan.primary.ics_data,
            item=plan.primary.item,
        ),
        split=CommittedResource(
            url=split_url,
            etag=split_etag,
            ics_data=split_ics,
            item=split_item,
        ),
    )
