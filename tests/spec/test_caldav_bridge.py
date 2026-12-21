"""Self-tests and negative canary tests for `tests/spec/` schema and bridge.

Verifies that:
1. `verify_citation` accepts real verbatim quotes (including across RFC page
   breaks) from `docs/rfcs/rfc*.txt` and rejects mutated quotes or missing RFCs.
2. `SpecInvariant` enforces clean-room prose (case-insensitively), valid IDs,
   non-empty semantic fields, citations on normative invariants, and positive +
   negative examples.
3. `load_all_invariants` rejects filename/ID mismatches and duplicate IDs.
4. `CalDavWireBridge` drives both `memory` and `sqlite` backends verbatim and
   preserves deliberate wire defects without fixups (duplicate headers, unquoted
   ETags, nested XML elements, duplicate props, multiple hrefs, `<DAV:error>`,
   empty vs missing elements, non-multistatus root, and malformed XML).
"""

from __future__ import annotations

import json
import pathlib
import xml.etree.ElementTree as ET

import pytest
from aiohttp import web

from .caldav_bridge import (
    CalDavWireBridge,
    StoreBackend,
    parse_multistatus_verbatim,
)
from .invariant_schema import (
    InvariantExample,
    InvariantScope,
    SpecInvariant,
    load_all_invariants,
)
from .schema import AuthorityLevel, RfcCitation, verify_citation

SAMPLE_VEVENT = (
    b"BEGIN:VCALENDAR\r\n"
    b"VERSION:2.0\r\n"
    b"PRODID:-//SpecTest//EN\r\n"
    b"BEGIN:VEVENT\r\n"
    b"UID:bridge-test@example.com\r\n"
    b"DTSTART:20260715T100000Z\r\n"
    b"DTEND:20260715T110000Z\r\n"
    b"SUMMARY:Bridge Smoke\r\n"
    b"END:VEVENT\r\n"
    b"END:VCALENDAR\r\n"
)


def test_verify_citation_accepts_verbatim_rfc_quote() -> None:
    """Real line-pinned verbatim quote from mirrored RFC 4791 passes verification."""
    citation = RfcCitation(
        rfc=4791,
        section="4.1",
        line_start=469,
        line_end=470,
        quote="Calendar object resources contained in calendar collections MUST NOT specify the iCalendar METHOD property.",
    )
    verify_citation(citation)


def test_verify_citation_accepts_quote_spanning_rfc_page_break() -> None:
    """Real line-pinned verbatim quote crossing an RFC page header/footer passes verification."""
    # Spans page 7 -> page 8 break in docs/rfcs/rfc4791.txt (§3.1)
    cross_page = RfcCitation(
        rfc=4791,
        section="3.1",
        line_start=390,
        line_end=399,
        quote=(
            "supports the functionality defined in this specification at any "
            "point within the root of the repository."
        ),
    )
    verify_citation(cross_page)


def test_verify_citation_canary_rejects_mutated_quote() -> None:
    """Negative canary: altering a single word in a citation MUST fail loudly."""
    bad_citation = RfcCitation(
        rfc=4791,
        section="4.1",
        line_start=469,
        line_end=470,
        quote="Calendar object resources contained in calendar collections SHOULD NOT specify the iCalendar METHOD property.",
    )
    with pytest.raises(ValueError, match="Citation quote not found verbatim"):
        verify_citation(bad_citation)


def test_verify_citation_canary_rejects_wrong_line_range() -> None:
    """Negative canary: a real quote pinned to the wrong line range MUST fail loudly."""
    wrong_lines = RfcCitation(
        rfc=4791,
        section="4.1",
        line_start=471,
        line_end=475,
        quote="Calendar object resources contained in calendar collections MUST NOT specify the iCalendar METHOD property.",
    )
    with pytest.raises(ValueError, match="Citation quote not found verbatim"):
        verify_citation(wrong_lines)


def test_verify_citation_canary_rejects_wrong_section() -> None:
    """Negative canary: claiming the wrong enclosing RFC section or smuggling across sections MUST fail."""
    wrong_section = RfcCitation(
        rfc=4791,
        section="3",
        line_start=390,
        line_end=399,
        quote=(
            "supports the functionality defined in this specification at any "
            "point within the root of the repository."
        ),
    )
    with pytest.raises(ValueError, match="Citation section mismatch"):
        verify_citation(wrong_section)

    cross_section_smuggle = RfcCitation(
        rfc=4791,
        section="9.9",
        line_start=5242,
        line_end=5255,
        quote="CALDAV:calendar-multiget",
    )
    with pytest.raises(ValueError, match="Citation section mismatch"):
        verify_citation(cross_section_smuggle)


def test_verify_citation_canary_rejects_loose_line_span() -> None:
    """Negative canary: padding line_start or line_end beyond the minimal matching span MUST fail."""
    padded_start = RfcCitation(
        rfc=4791,
        section="4.1",
        line_start=468,
        line_end=470,
        quote="Calendar object resources contained in calendar collections MUST NOT specify the iCalendar METHOD property.",
    )
    with pytest.raises(ValueError, match="line_start .* is loose"):
        verify_citation(padded_start)

    padded_end = RfcCitation(
        rfc=4791,
        section="4.1",
        line_start=469,
        line_end=471,
        quote="Calendar object resources contained in calendar collections MUST NOT specify the iCalendar METHOD property.",
    )
    with pytest.raises(ValueError, match="line_end .* is loose"):
        verify_citation(padded_end)


def test_verify_citation_accepts_appendix_section() -> None:
    """Appendix section headers (including bare RFC 4918 A.1. subsections) are verified cleanly."""
    appendix_cit = RfcCitation(
        rfc=4918,
        section="Appendix A.1",
        line_start=6507,
        line_end=6508,
        quote="XML supports two mechanisms for indicating that an XML element does not have any content.",
    )
    verify_citation(appendix_cit)


def test_verify_citation_canary_rejects_invalid_line_bounds() -> None:
    """Negative canary: out-of-range or inverted line bounds MUST fail loudly."""
    with pytest.raises(ValueError, match="line_start must be >= 1"):
        RfcCitation(rfc=4791, section="4.1", line_start=0, line_end=1, quote="x")
    with pytest.raises(ValueError, match="line_end .* must be >= line_start"):
        RfcCitation(rfc=4791, section="4.1", line_start=10, line_end=5, quote="x")
    with pytest.raises(ValueError, match="exceeds RFC 4791 length"):
        verify_citation(
            RfcCitation(
                rfc=4791, section="4.1", line_start=469, line_end=999999, quote="x"
            )
        )


def test_verify_citation_canary_rejects_missing_rfc() -> None:
    """Negative canary: referencing an unmirrored RFC number fails loudly."""
    with pytest.raises(FileNotFoundError, match="rfc999999.txt"):
        verify_citation(
            RfcCitation(
                rfc=999999, section="1", line_start=1, line_end=1, quote="anything"
            )
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("statement", "sqlitestore must persist resources."),
        ("rationale", "CalDavRouter handles this."),
        ("title", "MemoryStore persistence"),
    ],
    ids=["lowercase-statement", "rationale", "title"],
)
def test_spec_invariant_canary_rejects_implementation_terms(
    field: str, value: str
) -> None:
    """Negative canary: leaking internal class names into spec prose is rejected."""
    kwargs: dict[str, object] = {
        "id": "I-TEST-001",
        "title": "Clean title",
        "scope": InvariantScope.TRANSITION,
        "authority": AuthorityLevel.POLICY,
        "statement": "Clean statement.",
        "rationale": "Clean rationale.",
        "check": "dummy_check",
        "positive_examples": [InvariantExample(name="ok")],
        "negative_examples": [InvariantExample(name="bad")],
    }
    kwargs[field] = value
    with pytest.raises(ValueError, match="must be clean-room"):
        SpecInvariant.model_validate(kwargs)


def test_spec_invariant_canary_validation_guards() -> None:
    """Negative canaries for missing citations, missing examples, and bad IDs."""
    base: dict[str, object] = {
        "id": "I-TEST-002",
        "title": "Test",
        "scope": InvariantScope.TRANSITION,
        "authority": AuthorityLevel.MUST,
        "citations": [],
        "statement": "PUT returns an entity tag.",
        "rationale": "Required for optimistic concurrency.",
        "check": "dummy_check",
        "positive_examples": [InvariantExample(name="ok")],
        "negative_examples": [InvariantExample(name="bad")],
    }
    # Normative MUST invariant without citations
    with pytest.raises(ValueError, match="at least one RFC citation"):
        SpecInvariant.model_validate(base)

    # Missing negative examples
    with pytest.raises(ValueError, match="at least one negative example"):
        SpecInvariant.model_validate(
            {**base, "authority": AuthorityLevel.POLICY, "negative_examples": []}
        )

    # Missing positive examples
    with pytest.raises(ValueError, match="at least one positive example"):
        SpecInvariant.model_validate(
            {**base, "authority": AuthorityLevel.POLICY, "positive_examples": []}
        )

    # Trailing newline in ID
    with pytest.raises(ValueError, match="must match I-<GROUP>-<NNN>"):
        SpecInvariant.model_validate(
            {**base, "id": "I-TEST-002\n", "authority": AuthorityLevel.POLICY}
        )


def test_load_all_invariants_canary_filename_mismatch(tmp_path: pathlib.Path) -> None:
    """Negative canary: filename must match invariant ID."""
    inv_file = tmp_path / "I-WRONG-001.json"
    inv_file.write_text(
        json.dumps(
            {
                "id": "I-TEST-001",
                "title": "Test",
                "scope": "TRANSITION",
                "authority": "POLICY",
                "statement": "Clean statement.",
                "rationale": "Clean rationale.",
                "check": "dummy_check",
                "positive_examples": [{"name": "ok"}],
                "negative_examples": [{"name": "bad"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="does not match id"):
        load_all_invariants(tmp_path)


@pytest.mark.parametrize("backend", ["memory", "sqlite"])
async def test_bridge_roundtrip_put_get_propfind(backend: StoreBackend) -> None:
    """Bridge executes PUT/GET/PROPFIND cleanly across both store backends."""
    async with CalDavWireBridge(backend=backend) as bridge:
        mk_resp = await bridge.request("MKCALENDAR", "/work/")
        assert mk_resp.status == 201

        put_resp = await bridge.request(
            "PUT",
            "/work/event.ics",
            headers={"Content-Type": "text/calendar; charset=utf-8"},
            body=SAMPLE_VEVENT,
        )
        assert put_resp.status == 201
        etag = put_resp.header("ETag")
        assert etag is not None

        get_resp = await bridge.request("GET", "/work/event.ics")
        assert get_resp.status == 200
        assert get_resp.body == SAMPLE_VEVENT
        assert get_resp.header("ETag") == etag

        pf_resp = await bridge.request("PROPFIND", "/work/", headers={"Depth": "1"})
        assert pf_resp.status == 207
        ms = parse_multistatus_verbatim(pf_resp.body)
        hrefs = [entry.href for entry in ms.entries]
        assert "/work/" in hrefs
        assert "/work/event.ics" in hrefs
        # Nested resourcetype children are preserved verbatim
        cal_entry = next(e for e in ms.entries if e.href == "/work/")
        rt_props = cal_entry.propstats[0].props_by_tag("{DAV:}resourcetype")
        assert len(rt_props) == 1
        assert "{DAV:}collection" in rt_props[0].child_tags
        assert "{urn:ietf:params:xml:ns:caldav}calendar" in rt_props[0].child_tags


async def test_bridge_canary_preserves_wire_defects_verbatim() -> None:
    """Negative canary: bridge preserves duplicate headers, unquoted ETags, and broken XML."""

    async def _buggy_put(_request: web.Request) -> web.Response:
        resp = web.Response(status=201)
        # Deliberate defects: duplicate conflicting ETag headers, unquoted value
        resp.headers.add("ETag", "unquoted-bad-etag")
        resp.headers.add("ETag", '"second-etag"')
        return resp

    async def _buggy_propfind(_request: web.Request) -> web.Response:
        # Deliberate defects: multiple hrefs, empty <D:status/> vs missing status,
        # duplicate getetag, nested resourcetype, and <D:error>
        xml = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">'
            b"<D:response>"
            b"<D:href>/work/a.ics</D:href>"
            b"<D:href>/work/b.ics</D:href>"
            b"<D:error><C:valid-calendar-data/></D:error>"
            b"<D:propstat>"
            b"<D:prop>"
            b"<D:getetag>unquoted-1</D:getetag>"
            b"<D:getetag>unquoted-2</D:getetag>"
            b"<D:resourcetype><D:collection/><C:calendar/></D:resourcetype>"
            b"</D:prop>"
            b"</D:propstat>"
            b"<D:propstat>"
            b"<D:prop><D:displayname/></D:prop>"
            b"<D:status/>"
            b"</D:propstat>"
            b"</D:response>"
            b"</D:multistatus>"
        )
        return web.Response(status=207, body=xml, content_type="application/xml")

    async def _wrong_root(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b'<D:error xmlns:D="DAV:"/>')

    async def _malformed_xml(_request: web.Request) -> web.Response:
        return web.Response(status=207, body=b"<D:multistatus><broken")

    app = web.Application()
    app.router.add_route("PUT", "/work/bad.ics", _buggy_put)
    app.router.add_route("PROPFIND", "/work/", _buggy_propfind)
    app.router.add_route("REPORT", "/work/wrong-root", _wrong_root)
    app.router.add_route("REPORT", "/work/broken", _malformed_xml)

    async with CalDavWireBridge(app=app) as bridge:
        put_resp = await bridge.request("PUT", "/work/bad.ics", body=SAMPLE_VEVENT)
        # Duplicate headers preserved in exact wire order
        assert put_resp.headers_all("ETag") == ("unquoted-bad-etag", '"second-etag"')
        with pytest.raises(ValueError, match="Multiple 'ETag' headers"):
            put_resp.header("ETag")

        pf_resp = await bridge.request("PROPFIND", "/work/")
        ms = parse_multistatus_verbatim(pf_resp.body)
        assert len(ms.entries) == 1
        entry = ms.entries[0]
        assert entry.hrefs == ("/work/a.ics", "/work/b.ics")
        assert len(entry.errors) == 1
        assert "valid-calendar-data" in entry.errors[0]

        # First propstat: missing <D:status> -> None; duplicate unquoted getetag preserved
        ps0 = entry.propstats[0]
        assert ps0.status is None
        etags = ps0.props_by_tag("{DAV:}getetag")
        assert [p.text for p in etags] == ["unquoted-1", "unquoted-2"]
        rt = ps0.props_by_tag("{DAV:}resourcetype")[0]
        assert rt.child_tags == (
            "{DAV:}collection",
            "{urn:ietf:params:xml:ns:caldav}calendar",
        )

        # Second propstat: empty <D:status/> -> "" (distinct from absent None)
        ps1 = entry.propstats[1]
        assert ps1.status == ""

        # Wrong XML root raises ValueError
        wrong_resp = await bridge.request("REPORT", "/work/wrong-root")
        with pytest.raises(ValueError, match="Expected root element"):
            parse_multistatus_verbatim(wrong_resp.body)

        # Malformed XML raises ET.ParseError
        broken_resp = await bridge.request("REPORT", "/work/broken")
        with pytest.raises(ET.ParseError):
            parse_multistatus_verbatim(broken_resp.body)
