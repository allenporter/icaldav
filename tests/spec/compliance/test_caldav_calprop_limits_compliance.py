"""Live wire compliance suite for `I-CALPROP-006` (RFC 4791 §5.2.6–§5.2.9, §5.3.2.1)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import AsyncGenerator
from datetime import UTC, datetime

import pytest

from icaldav.protocol import CALDAV, CalDavError, CalDavProp
from icaldav.server import CalendarLimits, create_app
from icaldav.store.memory import MemoryStore
from icaldav.store.sqlite import SQLiteStore
from icaldav.store.types import CalendarResource, CalendarStore, CollectionKind
from icaldav.webdav.protocol import qname
from icaldav.webdav.store.types import CollectionPath, ResourcePath

from ..caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    VerbatimMultiStatusEntry,
    parse_multistatus_verbatim,
)
from ..invariant_registry import evaluate_raw
from ..oracle_policy import PolicyConfig
from ..wire_helpers import (
    BACKENDS,
    ICS_HEADERS,
    XML_HEADERS,
    extract_dav_error_tag,
    require_http_status_code,
)

_MIN_DT = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
_MAX_DT = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
_MIN_DT_STR = "20260101T000000Z"
_MAX_DT_STR = "20261231T235959Z"
_MAX_INSTANCES = 3
_MAX_ATTENDEES = 2

_LIMIT_SPECS = (
    (CalDavProp.MIN_DATE_TIME, "utc_datetime", _MIN_DT_STR),
    (CalDavProp.MAX_DATE_TIME, "utc_datetime", _MAX_DT_STR),
    (CalDavProp.MAX_INSTANCES, "positive_int", str(_MAX_INSTANCES)),
    (CalDavProp.MAX_ATTENDEES_PER_INSTANCE, "positive_int", str(_MAX_ATTENDEES)),
)
_LIMIT_TAGS = [qname(CALDAV, prop) for prop, _, _ in _LIMIT_SPECS]


def _make_event_ics(
    uid: str,
    *,
    dtstart: str = "20260715T100000Z",
    dtend: str = "20260715T110000Z",
    dtstamp: str = "20260715T000000Z",
    extra_props: str = "",
    extra_components: str = "",
    vtimezone: str = "",
) -> bytes:
    return (
        "BEGIN:VCALENDAR\r\n"
        "VERSION:2.0\r\n"
        "PRODID:-//Spec//EN\r\n"
        f"{vtimezone}"
        "BEGIN:VEVENT\r\n"
        f"UID:{uid}\r\n"
        f"DTSTAMP:{dtstamp}\r\n"
        f"DTSTART:{dtstart}\r\n"
        f"DTEND:{dtend}\r\n"
        f"{extra_props}"
        "SUMMARY:Limit test\r\n"
        "END:VEVENT\r\n"
        f"{extra_components}"
        "END:VCALENDAR\r\n"
    ).encode()


_NY_TZ = (
    "BEGIN:VTIMEZONE\r\n"
    "TZID:America/New_York\r\n"
    "BEGIN:STANDARD\r\n"
    "DTSTART:19701101T020000\r\n"
    "TZOFFSETFROM:-0400\r\n"
    "TZOFFSETTO:-0500\r\n"
    "END:STANDARD\r\n"
    "END:VTIMEZONE\r\n"
)

_TOO_EARLY_ICS = _make_event_ics(
    "early@example.com",
    dtstart="20251231T235959Z",
    dtend="20260101T010000Z",
)
_TOO_LATE_ICS = _make_event_ics(
    "late@example.com",
    dtstart="20261231T230000Z",
    dtend="20270101T000000Z",
)
_TOO_MANY_INSTANCES_ICS = _make_event_ics(
    "many-inst@example.com",
    extra_props="RRULE:FREQ=DAILY;COUNT=4\r\n",
)
_TOO_MANY_ATTENDEES_ICS = _make_event_ics(
    "many-att@example.com",
    extra_props=(
        "ATTENDEE:mailto:a@example.com\r\n"
        "ATTENDEE:mailto:b@example.com\r\n"
        "ATTENDEE:mailto:c@example.com\r\n"
    ),
)

_SEEDED_VIOLATIONS = (
    ("early.ics", "early@example.com", _TOO_EARLY_ICS, CalDavError.MIN_DATE_TIME),
    ("late.ics", "late@example.com", _TOO_LATE_ICS, CalDavError.MAX_DATE_TIME),
    (
        "many-inst.ics",
        "many-inst@example.com",
        _TOO_MANY_INSTANCES_ICS,
        CalDavError.MAX_INSTANCES,
    ),
    (
        "many-att.ics",
        "many-att@example.com",
        _TOO_MANY_ATTENDEES_ICS,
        CalDavError.MAX_ATTENDEES_PER_INSTANCE,
    ),
)


def _single_entry(body: bytes) -> VerbatimMultiStatusEntry:
    ms = parse_multistatus_verbatim(body)
    assert len(ms.entries) == 1, f"Expected 1 multistatus entry, got {len(ms.entries)}"
    return ms.entries[0]


def _prop_info(
    entry: VerbatimMultiStatusEntry, prop_tag: str
) -> tuple[int, str, list[str]]:
    for ps in entry.propstats:
        code = require_http_status_code(ps.status)
        matches = ps.props_by_tag(prop_tag)
        if matches:
            assert len(matches) == 1
            errs = [
                child.tag for err_xml in ps.errors for child in ET.fromstring(err_xml)
            ]
            return code, matches[0].xml, errs
    raise AssertionError(f"Property {prop_tag} missing from multistatus entry")


def _extract_error_conditions(body: bytes) -> list[str]:
    tag = extract_dav_error_tag(body)
    return [tag] if tag is not None else []


async def _propfind_xml(
    wire: CalDavWireBridge, path: str, inner_xml: str
) -> tuple[int, VerbatimMultiStatusEntry]:
    body = (
        '<?xml version="1.0" encoding="utf-8"?>'
        f'<D:propfind xmlns:D="DAV:" xmlns:C="{CALDAV}">{inner_xml}</D:propfind>'
    ).encode()
    resp = await wire.request(
        "PROPFIND", path, headers={"Depth": "0", **XML_HEADERS}, body=body
    )
    return resp.status, _single_entry(resp.body)


@pytest.fixture(params=BACKENDS)
async def limited_bridge(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[CalDavWireBridge]:
    """Yield a wire bridge configured with all four RFC 4791 §5.2.6–§5.2.9 limits."""
    backend: StoreBackend = request.param
    store: CalendarStore = (
        MemoryStore() if backend == "memory" else SQLiteStore(":memory:")
    )
    src_coll = CollectionPath("/src")
    await store.create_collection(src_coll, kind=CollectionKind.CALENDAR)
    for name, uid, payload, _ in _SEEDED_VIOLATIONS:
        await store.save_resource(
            CalendarResource(
                path=ResourcePath(f"/src/{name}"),
                etag=f"seed-{name}",
                ics_data=payload.decode("utf-8"),
                uid=uid,
            )
        )
    app = create_app(
        store,
        default_user="user",
        limits=CalendarLimits(
            min_date_time=_MIN_DT,
            max_date_time=_MAX_DT,
            max_instances=_MAX_INSTANCES,
            max_attendees_per_instance=_MAX_ATTENDEES,
        ),
    )
    try:
        async with CalDavWireBridge(app=app) as wire_bridge:
            yield wire_bridge
    finally:
        await store.close()


@pytest.mark.spec_invariant("I-CALPROP-006")
async def test_i_calprop_006_discovery_allprop_and_protection(
    limited_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-006: limits appear on calendars only, omit from bare allprop, and stay protected."""
    assert (await limited_bridge.request("MKCALENDAR", "/cal/")).status == 201
    assert (await limited_bridge.request("MKCOL", "/folder/")).status == 201
    assert (
        await limited_bridge.request(
            "PUT", "/cal/ok.ics", headers=ICS_HEADERS, body=_make_event_ics("ok@ex")
        )
    ).status == 201

    prop_xml = (
        "<D:prop>" + "".join(f"<C:{p}/>" for p, _, _ in _LIMIT_SPECS) + "</D:prop>"
    )
    status, cal_entry = await _propfind_xml(limited_bridge, "/cal/", prop_xml)
    for prop, value_kind, expected in _LIMIT_SPECS:
        p_status, raw_xml, _ = _prop_info(cal_entry, qname(CALDAV, prop))
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "limit_prop",
                    "is_calendar": True,
                    "value_kind": value_kind,
                    "expected_value": expected,
                },
                response={
                    "status": status,
                    "prop_status": p_status,
                    "raw_value": ET.fromstring(raw_xml).text or "",
                },
            )
            == []
        )

    for non_cal in ("/", "/principals/user/", "/folder/", "/cal/ok.ics"):
        nc_status, nc_entry = await _propfind_xml(limited_bridge, non_cal, prop_xml)
        for prop, value_kind, _ in _LIMIT_SPECS:
            p_status, _, _ = _prop_info(nc_entry, qname(CALDAV, prop))
            assert (
                evaluate_raw(
                    "calprop_calendar_limits",
                    policy=spec_policy,
                    operation={
                        "kind": "limit_prop",
                        "is_calendar": False,
                        "value_kind": value_kind,
                    },
                    response={"status": nc_status, "prop_status": p_status},
                )
                == []
            )

    allprop_status, allprop_entry = await _propfind_xml(
        limited_bridge, "/cal/", "<D:allprop/>"
    )
    returned_allprop = [
        prop.tag
        for ps in allprop_entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    ]
    assert (
        evaluate_raw(
            "calprop_calendar_limits",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": True,
                "calprops": _LIMIT_TAGS,
            },
            response={
                "status": allprop_status,
                "returned_200_tags": returned_allprop,
            },
        )
        == []
    )

    inc_xml = (
        "<D:allprop/><D:include>"
        + "".join(f"<C:{p}/>" for p, _, _ in _LIMIT_SPECS)
        + "</D:include>"
    )
    inc_status, inc_entry = await _propfind_xml(limited_bridge, "/cal/", inc_xml)
    returned_inc = [
        prop.tag
        for ps in inc_entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    ]
    assert (
        evaluate_raw(
            "calprop_calendar_limits",
            policy=spec_policy,
            operation={
                "kind": "allprop_exclusion",
                "bare_allprop": False,
                "calprops": _LIMIT_TAGS,
            },
            response={"status": inc_status, "returned_200_tags": returned_inc},
        )
        == []
    )

    pn_status, pn_entry = await _propfind_xml(limited_bridge, "/cal/", "<D:propname/>")
    pn_tags = {
        prop.tag
        for ps in pn_entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    }
    assert pn_status == 207
    assert set(_LIMIT_TAGS).issubset(pn_tags)

    for prop, _, expected in _LIMIT_SPECS:
        tag = qname(CALDAV, prop)
        for update_xml in (
            f"<D:set><D:prop><C:{prop}>99</C:{prop}></D:prop></D:set>",
            f"<D:remove><D:prop><C:{prop}/></D:prop></D:remove>",
        ):
            patch = (
                '<?xml version="1.0" encoding="utf-8"?>'
                f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{CALDAV}">'
                f"{update_xml}</D:propertyupdate>"
            ).encode()
            pp = await limited_bridge.request(
                "PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch
            )
            p_status, _, p_errs = _prop_info(_single_entry(pp.body), tag)
            _, after_entry = await _propfind_xml(
                limited_bridge, "/cal/", f"<D:prop><C:{prop}/></D:prop>"
            )
            _, after_xml, _ = _prop_info(after_entry, tag)
            assert (
                evaluate_raw(
                    "calprop_calendar_limits",
                    policy=spec_policy,
                    operation={
                        "kind": "protected_property_rejection",
                        "property_tag": tag,
                    },
                    response={
                        "status": pp.status,
                        "prop_status": p_status,
                        "error_conditions": p_errs,
                    },
                    after={"unchanged": ET.fromstring(after_xml).text == expected},
                )
                == []
            )

        mk_bad = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{CALDAV}">'
            f"<D:set><D:prop><C:{prop}>99</C:{prop}></D:prop></D:set>"
            "</C:mkcalendar>"
        ).encode()
        mk_resp = await limited_bridge.request(
            "MKCALENDAR", f"/cal-bad-{prop}/", headers=XML_HEADERS, body=mk_bad
        )
        m_status, _, m_errs = _prop_info(_single_entry(mk_resp.body), tag)
        probe_mk = await limited_bridge.request("GET", f"/cal-bad-{prop}/")
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": tag,
                },
                response={
                    "status": mk_resp.status,
                    "prop_status": m_status,
                    "error_conditions": m_errs,
                },
                after={"unchanged": probe_mk.status == 404},
            )
            == []
        )


@pytest.mark.spec_invariant("I-CALPROP-006")
async def test_i_calprop_006_put_copy_move_rejections_and_acceptances(
    limited_bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-006: PUT, COPY, and MOVE reject violations and accept boundary/non-overridden cases."""
    assert (await limited_bridge.request("MKCALENDAR", "/cal/")).status == 201

    for src_name, _, payload, expected_err in _SEEDED_VIOLATIONS:
        put_resp = await limited_bridge.request(
            "PUT", f"/cal/put-{src_name}", headers=ICS_HEADERS, body=payload
        )
        put_probe = await limited_bridge.request("GET", f"/cal/put-{src_name}")
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": "PUT",
                    "should_succeed": False,
                    "expected_precondition": qname(CALDAV, expected_err),
                },
                response={
                    "status": put_resp.status,
                    "error_conditions": _extract_error_conditions(put_resp.body),
                },
                after={"dest_exists": put_probe.status != 404},
            )
            == []
        )

        for method in ("COPY", "MOVE"):
            dest = f"/cal/{method.lower()}-{src_name}"
            cm_resp = await limited_bridge.request(
                method, f"/src/{src_name}", headers={"Destination": dest}
            )
            dest_probe = await limited_bridge.request("GET", dest)
            src_probe = await limited_bridge.request("GET", f"/src/{src_name}")
            assert (
                evaluate_raw(
                    "calprop_calendar_limits",
                    policy=spec_policy,
                    operation={
                        "kind": "write_precondition",
                        "method": method,
                        "should_succeed": False,
                        "expected_precondition": qname(CALDAV, expected_err),
                    },
                    response={
                        "status": cm_resp.status,
                        "error_conditions": _extract_error_conditions(cm_resp.body),
                    },
                    after={
                        "dest_exists": dest_probe.status != 404,
                        "src_exists": src_probe.status == 200,
                    },
                )
                == []
            )

    # Non-overridden recurring component generating instances past max-date-time MUST succeed.
    accept_cases = (
        (
            "exact-bounds.ics",
            _make_event_ics(
                "bounds@example.com",
                dtstart=_MIN_DT_STR,
                dtend=_MAX_DT_STR,
                dtstamp=_MIN_DT_STR,
            ),
        ),
        (
            "non-overridden-past-max.ics",
            _make_event_ics(
                "recur-past-max@example.com",
                dtstart="20261230T100000Z",
                dtend="20261230T110000Z",
                extra_props="RRULE:FREQ=DAILY;COUNT=3\r\n",
            ),
        ),
        (
            "vtimezone-anchor.ics",
            (
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Spec//EN\r\n"
                f"{_NY_TZ}"
                "BEGIN:VEVENT\r\nUID:ny@example.com\r\n"
                "DTSTAMP:20260715T000000Z\r\n"
                "DTSTART;TZID=America/New_York:20260715T100000\r\n"
                "DTEND;TZID=America/New_York:20260715T110000\r\n"
                "SUMMARY:NY\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
            ).encode(),
        ),
        (
            "override-attendees-per-instance.ics",
            _make_event_ics(
                "att-override@example.com",
                extra_props=(
                    "RRULE:FREQ=DAILY;COUNT=3\r\n"
                    "ATTENDEE:mailto:a@example.com\r\n"
                    "ATTENDEE:mailto:b@example.com\r\n"
                ),
                extra_components=(
                    "BEGIN:VEVENT\r\nUID:att-override@example.com\r\n"
                    "DTSTAMP:20260715T000000Z\r\n"
                    "RECURRENCE-ID:20260716T100000Z\r\n"
                    "DTSTART:20260716T120000Z\r\nDTEND:20260716T130000Z\r\n"
                    "ATTENDEE:mailto:c@example.com\r\n"
                    "ATTENDEE:mailto:d@example.com\r\n"
                    "END:VEVENT\r\n"
                ),
            ),
        ),
    )
    for name, body in accept_cases:
        resp = await limited_bridge.request(
            "PUT", f"/cal/{name}", headers=ICS_HEADERS, body=body
        )
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "write_precondition",
                    "method": "PUT",
                    "should_succeed": True,
                },
                response={"status": resp.status},
            )
            == []
        )

    # Overridden instance past max-date-time MUST fail with <CALDAV:max-date-time/>.
    overridden_late = _make_event_ics(
        "override-late@example.com",
        dtstart="20261230T100000Z",
        dtend="20261230T110000Z",
        extra_props="RRULE:FREQ=DAILY;COUNT=3\r\n",
        extra_components=(
            "BEGIN:VEVENT\r\nUID:override-late@example.com\r\n"
            "DTSTAMP:20260715T000000Z\r\n"
            "RECURRENCE-ID:20270101T100000Z\r\n"
            "DTSTART:20270101T120000Z\r\nDTEND:20270101T130000Z\r\n"
            "END:VEVENT\r\n"
        ),
    )
    late_ov_resp = await limited_bridge.request(
        "PUT", "/cal/override-late.ics", headers=ICS_HEADERS, body=overridden_late
    )
    assert (
        evaluate_raw(
            "calprop_calendar_limits",
            policy=spec_policy,
            operation={
                "kind": "write_precondition",
                "method": "PUT",
                "should_succeed": False,
                "expected_precondition": qname(CALDAV, CalDavError.MAX_DATE_TIME),
            },
            response={
                "status": late_ov_resp.status,
                "error_conditions": _extract_error_conditions(late_ov_resp.body),
            },
            after={
                "dest_exists": (
                    await limited_bridge.request("GET", "/cal/override-late.ics")
                ).status
                != 404
            },
        )
        == []
    )


@pytest.mark.spec_invariant("I-CALPROP-006")
async def test_i_calprop_006_unset_limits_remain_protected_and_omitted(
    bridge: CalDavWireBridge,
    spec_policy: PolicyConfig,
) -> None:
    """I-CALPROP-006: when unconfigured, limits return 404, omit from propname, and reject writes."""
    assert (await bridge.request("MKCALENDAR", "/cal/")).status == 201
    prop_xml = (
        "<D:prop>" + "".join(f"<C:{p}/>" for p, _, _ in _LIMIT_SPECS) + "</D:prop>"
    )
    pf_status, pf_entry = await _propfind_xml(bridge, "/cal/", prop_xml)
    assert pf_status == 207
    for prop, _, _ in _LIMIT_SPECS:
        p_status, _, _ = _prop_info(pf_entry, qname(CALDAV, prop))
        assert p_status == 404

    pn_status, pn_entry = await _propfind_xml(bridge, "/cal/", "<D:propname/>")
    assert pn_status == 207
    pn_tags = {
        prop.tag
        for ps in pn_entry.propstats
        if require_http_status_code(ps.status) == 200
        for prop in ps.props
    }
    assert set(_LIMIT_TAGS).isdisjoint(pn_tags)

    for prop, _, _ in _LIMIT_SPECS:
        tag = qname(CALDAV, prop)
        patch = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<D:propertyupdate xmlns:D="DAV:" xmlns:C="{CALDAV}">'
            f"<D:set><D:prop><C:{prop}>10</C:{prop}></D:prop></D:set>"
            "</D:propertyupdate>"
        ).encode()
        pp = await bridge.request("PROPPATCH", "/cal/", headers=XML_HEADERS, body=patch)
        pp_status, _, pp_errs = _prop_info(_single_entry(pp.body), tag)
        _, after_entry = await _propfind_xml(
            bridge, "/cal/", f"<D:prop><C:{prop}/></D:prop>"
        )
        after_status, _, _ = _prop_info(after_entry, tag)
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": tag,
                },
                response={
                    "status": pp.status,
                    "prop_status": pp_status,
                    "error_conditions": pp_errs,
                },
                after={"unchanged": after_status == 404},
            )
            == []
        )

        mk_bad = (
            '<?xml version="1.0" encoding="utf-8"?>'
            f'<C:mkcalendar xmlns:D="DAV:" xmlns:C="{CALDAV}">'
            f"<D:set><D:prop><C:{prop}>10</C:{prop}></D:prop></D:set>"
            "</C:mkcalendar>"
        ).encode()
        mk_resp = await bridge.request(
            "MKCALENDAR", f"/cal-{prop}/", headers=XML_HEADERS, body=mk_bad
        )
        p_status, _, p_errs = _prop_info(_single_entry(mk_resp.body), tag)
        probe_mk = await bridge.request("GET", f"/cal-{prop}/")
        assert (
            evaluate_raw(
                "calprop_calendar_limits",
                policy=spec_policy,
                operation={
                    "kind": "protected_property_rejection",
                    "property_tag": tag,
                },
                response={
                    "status": mk_resp.status,
                    "prop_status": p_status,
                    "error_conditions": p_errs,
                },
                after={"unchanged": probe_mk.status == 404},
            )
            == []
        )
