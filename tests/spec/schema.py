"""Clean-room RFC citation schema and byte-for-byte verifier for `tests/spec/`."""

from __future__ import annotations

import pathlib
import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, field_validator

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

_RFC_TEXT_CACHE: dict[int, str] = {}


class AuthorityLevel(StrEnum):
    """Normative strength of an invariant (RFC 2119 + explicit local policy)."""

    MUST = "MUST"
    SHOULD = "SHOULD"
    MAY = "MAY"
    POLICY = "POLICY"


class RfcCitation(BaseModel):
    """A verbatim citation into a mirrored RFC under `docs/rfcs/rfc*.txt`."""

    model_config = ConfigDict(extra="forbid")

    rfc: int
    section: str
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


def _normalize_rfc_text(raw: str) -> str:
    """Strip RFC page headers/footers and normalize whitespace for quote matching."""
    without_breaks = _RFC_PAGE_BREAK_RE.sub(" ", raw.replace("\r\n", "\n"))
    return _WHITESPACE_RE.sub(" ", without_breaks).strip()


def _load_normalized_rfc(rfc: int) -> str:
    """Load and cache normalized text of `docs/rfcs/rfc{rfc}.txt`."""
    cached = _RFC_TEXT_CACHE.get(rfc)
    if cached is not None:
        return cached
    rfc_path = RFCS_DIR / f"rfc{rfc}.txt"
    if not rfc_path.is_file():
        raise FileNotFoundError(
            f"Mirrored RFC text not found: {rfc_path.relative_to(REPO_ROOT)}"
        )
    normalized = _normalize_rfc_text(rfc_path.read_text(encoding="utf-8"))
    _RFC_TEXT_CACHE[rfc] = normalized
    return normalized


def verify_citation(citation: RfcCitation) -> None:
    """Verify that `citation.quote` appears verbatim in `docs/rfcs/rfc{rfc}.txt`.

    Raises:
        FileNotFoundError: If the mirrored RFC text does not exist.
        ValueError: If the normalized quote is not found verbatim in the RFC text.
    """
    rfc_text = _load_normalized_rfc(citation.rfc)
    normalized_quote = _WHITESPACE_RE.sub(" ", citation.quote).strip()
    if normalized_quote not in rfc_text:
        raise ValueError(
            f"Citation quote not found verbatim in RFC {citation.rfc} "
            f"(§{citation.section}): {normalized_quote!r}"
        )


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
