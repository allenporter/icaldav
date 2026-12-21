"""Clean-room RFC citation schema and byte-for-byte verifier for `tests/spec/`."""

from __future__ import annotations

import pathlib
import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, field_validator, model_validator

SPEC_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SPEC_DIR.parent.parent
RFCS_DIR = REPO_ROOT / "docs" / "rfcs"

# Clean-room rule: spec statements and rationales must describe RFC behavior,
# not internal implementation symbols.
FORBIDDEN_IMPLEMENTATION_TERMS = (
    "SQLiteStore",
    "MemoryStore",
    "CoreWebDavEngine",
    "CalDavRouter",
    "CalDavClient",
    "CalDavSyncManager",
    "PropfindHandler",
    "ReportHandler",
    "ResourceHandler",
    "CollectionHandler",
    "icaldav",
    "aiohttp",
)

# RFC plain-text page break: footer line with [Page N], optional form-feed (\f)
# and blank lines, followed by the next page's "RFC NNNN ..." header line.
_RFC_PAGE_BREAK_RE = re.compile(
    r"\n[^\n]*\[Page \d+\][ \t]*\n(?:\s*\f)?\s*RFC \d+[^\n]*\n",
    re.MULTILINE,
)
_WHITESPACE_RE = re.compile(r"\s+")
# Column-0 RFC section header: e.g. "9.9.  Title", "Appendix A.  Title", or "A.1.  Title"
_RFC_SECTION_HEADER_RE = re.compile(
    r"^(?:Appendix\s+([A-Z](?:\.\d+)*)\.?|([A-Z]\.\d+(?:\.\d+)*)\.|(\d+(?:\.\d+)*)\.?)\s+\S"
)

_RFC_LINES_CACHE: dict[int, tuple[str, ...]] = {}


class AuthorityLevel(StrEnum):
    """Normative strength of an invariant (RFC 2119 + explicit local policy)."""

    MUST = "MUST"
    SHOULD = "SHOULD"
    MAY = "MAY"
    POLICY = "POLICY"


class RfcCitation(BaseModel):
    """A line-pinned verbatim citation into a mirrored RFC under `docs/rfcs/rfc*.txt`."""

    model_config = ConfigDict(extra="forbid")

    rfc: int
    section: str
    line_start: int
    line_end: int
    quote: str

    @field_validator("section")
    @classmethod
    def _section_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("RFC citation section must be non-empty")
        return value

    @field_validator("quote")
    @classmethod
    def _quote_non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("RFC citation quote must be non-empty")
        return value

    @model_validator(mode="after")
    def _validate_line_bounds(self) -> RfcCitation:
        if self.line_start < 1:
            raise ValueError(f"line_start must be >= 1, got {self.line_start}")
        if self.line_end < self.line_start:
            raise ValueError(
                f"line_end ({self.line_end}) must be >= line_start ({self.line_start})"
            )
        return self


def _normalize_rfc_text(raw: str) -> str:
    """Strip RFC page headers/footers and normalize whitespace for quote matching."""
    without_breaks = _RFC_PAGE_BREAK_RE.sub(" ", raw.replace("\r\n", "\n"))
    return _WHITESPACE_RE.sub(" ", without_breaks).strip()


def _load_rfc_lines(rfc: int) -> tuple[str, ...]:
    """Load and cache raw lines of `docs/rfcs/rfc{rfc}.txt`."""
    cached = _RFC_LINES_CACHE.get(rfc)
    if cached is not None:
        return cached
    rfc_path = RFCS_DIR / f"rfc{rfc}.txt"
    if not rfc_path.is_file():
        raise FileNotFoundError(
            f"Mirrored RFC text not found: {rfc_path.relative_to(REPO_ROOT)}"
        )
    lines = tuple(
        rfc_path.read_text(encoding="utf-8").replace("\r\n", "\n").split("\n")
    )
    _RFC_LINES_CACHE[rfc] = lines
    return lines


def _enclosing_section(lines: tuple[str, ...], line_1based: int) -> str | None:
    """Return the enclosing RFC section identifier (e.g. '9.9' or 'Appendix A') at `line_1based`."""
    for idx in range(line_1based - 1, -1, -1):
        line = lines[idx]
        if line and not line[0].isspace():
            match = _RFC_SECTION_HEADER_RE.match(line)
            if match:
                appendix_id = match.group(1) or match.group(2)
                if appendix_id:
                    return f"Appendix {appendix_id}"
                return match.group(3)
    return None


def _span_contains(
    lines: tuple[str, ...], line_start: int, line_end: int, normalized_quote: str
) -> bool:
    span_text = "\n".join(lines[line_start - 1 : line_end])
    return normalized_quote in _normalize_rfc_text(span_text)


def _check_tight_line_span(
    citation: RfcCitation, lines: tuple[str, ...], normalized_quote: str
) -> None:
    if citation.line_start >= citation.line_end:
        return
    if _span_contains(
        lines, citation.line_start + 1, citation.line_end, normalized_quote
    ):
        raise ValueError(
            f"Citation line_start ({citation.line_start}) in RFC {citation.rfc} is loose; "
            f"quote still matches starting at L{citation.line_start + 1}"
        )
    if _span_contains(
        lines, citation.line_start, citation.line_end - 1, normalized_quote
    ):
        raise ValueError(
            f"Citation line_end ({citation.line_end}) in RFC {citation.rfc} is loose; "
            f"quote still matches ending at L{citation.line_end - 1}"
        )


def verify_citation(citation: RfcCitation) -> None:
    """Verify `citation.quote` is tightly pinned to `[line_start..line_end]` inside `section`.

    Raises:
        FileNotFoundError: If the mirrored RFC text does not exist.
        ValueError: If line bounds are out of range, either endpoint's enclosing section
            does not match `section`, the quote is not found verbatim in `[line_start..line_end]`,
            or the line span is looser than the minimal matching lines.
    """
    lines = _load_rfc_lines(citation.rfc)
    if citation.line_end > len(lines):
        raise ValueError(
            f"Citation line_end ({citation.line_end}) exceeds RFC {citation.rfc} "
            f"length ({len(lines)} lines)"
        )
    start_section = _enclosing_section(lines, citation.line_start)
    end_section = _enclosing_section(lines, citation.line_end)
    if start_section != citation.section or end_section != citation.section:
        raise ValueError(
            f"Citation section mismatch in RFC {citation.rfc} "
            f"at L{citation.line_start}-L{citation.line_end}: "
            f"claimed §{citation.section!r}, actual enclosing sections are "
            f"start=§{start_section!r}, end=§{end_section!r}"
        )
    normalized_quote = _WHITESPACE_RE.sub(" ", citation.quote).strip()
    if not _span_contains(
        lines, citation.line_start, citation.line_end, normalized_quote
    ):
        raise ValueError(
            f"Citation quote not found verbatim in RFC {citation.rfc} "
            f"(§{citation.section}, L{citation.line_start}-L{citation.line_end}): "
            f"{normalized_quote!r}"
        )
    _check_tight_line_span(citation, lines, normalized_quote)


def check_no_implementation_terms(text: str, field_name: str) -> str:
    """Reject internal implementation symbols in clean-room spec prose (case-insensitive)."""
    lowered = text.lower()
    for term in FORBIDDEN_IMPLEMENTATION_TERMS:
        if term.lower() in lowered:
            raise ValueError(
                f"{field_name} must be clean-room and not mention "
                f"implementation symbol {term!r}"
            )
    return text
