"""Self-tests and negative canary tests for `tests/spec/` RFC citation & invariant schema.

Verifies that:
1. `verify_citation` accepts real verbatim quotes (including across RFC page
   breaks) from `docs/rfcs/rfc*.txt` and rejects mutated quotes or missing RFCs.
2. `SpecInvariant` enforces clean-room prose (case-insensitively), valid IDs,
   non-empty semantic fields, citations on normative invariants, and positive +
   negative examples.
3. `load_all_invariants` rejects filename/ID mismatches and duplicate IDs.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

from .invariant_schema import (
    InvariantExample,
    InvariantScope,
    SpecInvariant,
    load_all_invariants,
)
from .schema import AuthorityLevel, RfcCitation, verify_citation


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


def test_clean_room_modules_do_not_import_icaldav_or_aiohttp() -> None:
    """Importing clean-room spec modules MUST NOT load `icaldav` or `aiohttp`."""
    code = (
        "import sys; "
        "import tests.spec.reference_oracle; "
        "import tests.spec.invariant_registry; "
        "import tests.spec.schema; "
        "leaked = sorted(m for m in sys.modules if m == 'icaldav' or m.startswith('icaldav.') "
        "or m == 'aiohttp' or m.startswith('aiohttp.')); "
        "assert not leaked, f'Clean-room leak: {leaked}'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Clean-room import check failed:\n{proc.stderr}"


def test_invariant_example_validates_policy_modes() -> None:
    """InvariantExample accepts valid policy_modes and rejects unknown modes/options."""
    ex = InvariantExample(
        name="valid-policy-override",
        policy_modes={"identical_put_etag_mode": "MAY_ROTATE"},
    )
    assert ex.policy_modes == {"identical_put_etag_mode": "MAY_ROTATE"}

    with pytest.raises(ValueError, match="Unknown policy mode"):
        InvariantExample(
            name="bad-mode",
            policy_modes={"nonexistent_mode": "FOO"},
        )

    with pytest.raises(ValueError, match="Invalid option"):
        InvariantExample(
            name="bad-option",
            policy_modes={"identical_put_etag_mode": "BOGUS"},
        )
