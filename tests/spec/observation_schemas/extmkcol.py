"""Strict observation payload schemas for RFC 5689 Extended MKCOL invariants (`I-EXTMKCOL-001` .. `I-EXTMKCOL-004`)."""

from __future__ import annotations

from typing import Literal, TypedDict

from pydantic import with_config

from .common import STRICT_CONFIG, CheckObservationSchema, schema


@with_config(STRICT_CONFIG)
class _ExtMkcol001Op(TypedDict, total=False):
    error_class: Literal["empty_mkcol", "malformed_xml", "non_xml", "wrong_root"]
    expected_status: Literal[405, 409]
    kind: Literal[
        "options_capability",
        "reject_invalid_request_body",
        "standard_mkcol_status_codes",
    ]


@with_config(STRICT_CONFIG)
class _ExtMkcol001Resp(TypedDict, total=False):
    dav_tokens: list[str]
    status: int


@with_config(STRICT_CONFIG)
class _ExtMkcol001After(TypedDict, total=False):
    collection_exists: bool
    unchanged: bool


@with_config(STRICT_CONFIG)
class _ExtMkcol002Op(TypedDict, total=False):
    expected_props: dict[str, str]
    expected_resourcetypes: list[str]
    kind: Literal[
        "create_collection_omitted_resourcetype",
        "create_collection_with_props",
        "multiple_set_document_order",
    ]
    requested_props: list[str]


@with_config(STRICT_CONFIG)
class _ExtMkcol002Resp(TypedDict, total=False):
    body_is_empty: bool
    content_type_is_xml: bool
    propstat_statuses: dict[str, int]
    root_tag: str | None
    status: int


@with_config(STRICT_CONFIG)
class _ExtMkcol002After(TypedDict, total=False):
    collection_exists: bool
    props: dict[str, str]
    resourcetypes: list[str]


@with_config(STRICT_CONFIG)
class _ExtMkcol003Op(TypedDict, total=False):
    expected_error_condition: str
    failing_prop: str
    kind: Literal[
        "invalid_resourcetype_precondition",
        "property_failure_atomic_rollback",
    ]
    unaffected_props: list[str]


@with_config(STRICT_CONFIG)
class _ExtMkcol003Resp(TypedDict, total=False):
    content_type_is_xml: bool
    failing_prop_errors: list[str]
    propstat_statuses: dict[str, int]
    root_tag: str | None
    status: int


@with_config(STRICT_CONFIG)
class _ExtMkcol003After(TypedDict, total=False):
    collection_exists: bool


@with_config(STRICT_CONFIG)
class _ExtMkcol004Op(TypedDict, total=False):
    expected_props: dict[str, str]
    kind: Literal["create_calendar_collection"]
    requested_props: list[str]


SCHEMAS: dict[str, CheckObservationSchema] = {
    "extmkcol_discovery_and_request_validation": schema(
        operation=_ExtMkcol001Op,
        response=_ExtMkcol001Resp,
        after=_ExtMkcol001After,
    ),
    "extmkcol_collection_creation": schema(
        operation=_ExtMkcol002Op,
        response=_ExtMkcol002Resp,
        after=_ExtMkcol002After,
    ),
    "extmkcol_atomicity_and_preconditions": schema(
        operation=_ExtMkcol003Op,
        response=_ExtMkcol003Resp,
        after=_ExtMkcol003After,
    ),
    "extmkcol_caldav_parity": schema(
        operation=_ExtMkcol004Op,
        response=_ExtMkcol002Resp,
        after=_ExtMkcol002After,
    ),
}
