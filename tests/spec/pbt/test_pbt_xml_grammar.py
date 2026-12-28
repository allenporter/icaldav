"""Hypothesis PBT for RFC 4918 §17 XML foreign-extension invariance (`I-XML-002`)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ..xml_grammar_cases import (
    _EXT_TAGS,
    _PARSER_CASES,
    _XML_S_CHUNKS,
    _inject_foreign_ext,
    _mutate_xml,
)


@pytest.mark.spec_invariant("I-XML-002")
@given(
    case_idx=st.integers(min_value=0, max_value=len(_PARSER_CASES) - 1),
    ext_tag=st.sampled_from(_EXT_TAGS),
    attr_val=st.text(alphabet="abc123-_", min_size=0, max_size=8),
    ws=st.sampled_from(_XML_S_CHUNKS),
    data=st.data(),
)
@settings(max_examples=60, deadline=None)
def test_hypothesis_foreign_extensions_preserve_parsed_ir(
    case_idx: int,
    ext_tag: str,
    attr_val: str,
    ws: str,
    data: st.DataObject,
) -> None:
    """I-XML-002 PBT: injecting foreign extensions and XML 1.0 S whitespace never alters parsed IR."""
    case = _PARSER_CASES[case_idx]
    path = data.draw(st.sampled_from(case.extensible_paths))
    baseline = case.parser(case.valid_xml)
    mutated = _mutate_xml(
        case.valid_xml,
        path,
        lambda el: _inject_foreign_ext(el, ext_tag, attr_val, ws),
    )
    assert case.parser(mutated) == baseline
