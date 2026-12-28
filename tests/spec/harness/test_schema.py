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

import ast
import json
import pathlib
import subprocess
import sys

import pytest

from ..invariant_schema import (
    InvariantExample,
    InvariantScope,
    SpecInvariant,
    load_all_invariants,
)
from ..schema import AuthorityLevel, RfcCitation, verify_citation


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


_SPEC_DIR = pathlib.Path(__file__).resolve().parent.parent


def _iter_top_level_tests(
    tree: ast.Module,
) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        node
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("test_")
    ]


def _module_assigns_pytestmark(tree: ast.Module) -> bool:
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if any(
                isinstance(target, ast.Name) and target.id == "pytestmark"
                for target in node.targets
            ):
                return True
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "pytestmark"
        ):
            return True
    return False


def _find_disallowed_test_constructs(tree: ast.Module, filename: str) -> list[str]:
    """Reject `class Test*` and module-level `Test* = ...` bindings that bypass per-function gates."""
    bad: list[str] = []
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            bad.append(f"{filename}::class {node.name}")
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.startswith("Test"):
                    bad.append(f"{filename}::{target.id}")
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id.startswith("Test")
        ):
            bad.append(f"{filename}::{node.target.id}")
    return bad


def _has_spec_invariant_decorator(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr == "spec_invariant":
            return True
    return False


def _is_hypothesis_test(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if (isinstance(target, ast.Name) and target.id == "given") or (
            isinstance(target, ast.Attribute) and target.attr == "given"
        ):
            return True
    return any(
        isinstance(child, ast.Call)
        and isinstance(child.func, ast.Name)
        and child.func.id == "run_state_machine_as_test"
        for child in ast.walk(node)
    )


def test_spec_root_has_no_loose_test_modules() -> None:
    """All spec test modules must live under compliance/, pbt/, differential/, or harness/."""
    loose = sorted(p.name for p in _SPEC_DIR.glob("test_*.py"))
    assert not loose, (
        "Do not place test_*.py directly under tests/spec/ "
        "(place under compliance/, pbt/, differential/, or harness/): "
        f"{loose}"
    )


def test_spec_test_modules_do_not_cross_import_other_test_modules() -> None:
    """Spec test modules must share fixtures via non-test helper modules, not import other `test_*.py` files."""
    cross_imports: list[str] = []
    for path in sorted(_SPEC_DIR.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(_SPEC_DIR)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                is_local_test = node.level > 0 or node.module.startswith("tests.")
                if is_local_test and any(
                    part.startswith("test_") for part in node.module.split(".")
                ):
                    cross_imports.append(f"{rel} -> {node.module}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("tests.") and any(
                        part.startswith("test_") for part in alias.name.split(".")
                    ):
                        cross_imports.append(f"{rel} -> {alias.name}")
    assert not cross_imports, (
        "Extract shared helpers into non-test modules under tests/spec/ instead of "
        f"importing across test_*.py modules: {cross_imports}"
    )


def test_compliance_modules_declare_per_test_spec_invariant_markers() -> None:
    """Every `compliance/test_*.py` must end with `_compliance.py`, ban `pytestmark`, tag every test with `spec_invariant`, and avoid Hypothesis."""
    bad_names: list[str] = []
    module_marks: list[str] = []
    disallowed_constructs: list[str] = []
    empty_modules: list[str] = []
    untagged: list[str] = []
    hypothesis_tests: list[str] = []

    for path in sorted((_SPEC_DIR / "compliance").glob("test_*.py")):
        if not path.name.endswith("_compliance.py"):
            bad_names.append(path.name)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if _module_assigns_pytestmark(tree):
            module_marks.append(path.name)
        disallowed_constructs.extend(_find_disallowed_test_constructs(tree, path.name))
        tests = _iter_top_level_tests(tree)
        if not tests:
            empty_modules.append(path.name)
        for node in tests:
            if not _has_spec_invariant_decorator(node):
                untagged.append(f"{path.name}::{node.name}")
            if _is_hypothesis_test(node):
                hypothesis_tests.append(f"{path.name}::{node.name}")

    assert (
        not bad_names
    ), f"Compliance modules must be named test_*_compliance.py: {bad_names}"
    assert not module_marks, (
        "Do not use module-level `pytestmark` in tests/spec/compliance/ "
        "(decorate each test function directly with @pytest.mark.spec_invariant): "
        f"{module_marks}"
    )
    assert not disallowed_constructs, (
        "Do not define Test* classes or Test* module bindings in tests/spec/compliance/ "
        "(use top-level def/async def test_* functions): "
        f"{disallowed_constructs}"
    )
    assert (
        not empty_modules
    ), f"Compliance modules without test_* functions: {empty_modules}"
    assert not untagged, (
        "Compliance tests without @pytest.mark.spec_invariant "
        "(tag them, move codec self-tests to harness/, or move unit tests to tests/): "
        f"{untagged}"
    )
    assert not hypothesis_tests, (
        "Hypothesis PBT functions inside tests/spec/compliance/ "
        "(move them to tests/spec/pbt/test_pbt_*.py): "
        f"{hypothesis_tests}"
    )


def test_pbt_modules_use_hypothesis_and_spec_invariant_markers() -> None:
    """Every `pbt/test_*.py` must be named `test_pbt_*.py`, ban `pytestmark`, and use Hypothesis + `spec_invariant` on every test."""
    bad_names: list[str] = []
    module_marks: list[str] = []
    disallowed_constructs: list[str] = []
    empty_modules: list[str] = []
    plain_tests: list[str] = []
    untagged: list[str] = []

    for path in sorted((_SPEC_DIR / "pbt").glob("test_*.py")):
        if not path.name.startswith("test_pbt_"):
            bad_names.append(path.name)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if _module_assigns_pytestmark(tree):
            module_marks.append(path.name)
        disallowed_constructs.extend(_find_disallowed_test_constructs(tree, path.name))
        tests = _iter_top_level_tests(tree)
        if not tests:
            empty_modules.append(path.name)
        for node in tests:
            if not _is_hypothesis_test(node):
                plain_tests.append(f"{path.name}::{node.name}")
            if not _has_spec_invariant_decorator(node):
                untagged.append(f"{path.name}::{node.name}")

    assert not bad_names, f"PBT modules must be named test_pbt_*.py: {bad_names}"
    assert not module_marks, (
        "Do not use module-level `pytestmark` in tests/spec/pbt/ "
        "(decorate each test function directly with @pytest.mark.spec_invariant): "
        f"{module_marks}"
    )
    assert not disallowed_constructs, (
        "Do not define Test* classes or Test* module bindings in tests/spec/pbt/ "
        "(use top-level def test_* with @given or run_state_machine_as_test): "
        f"{disallowed_constructs}"
    )
    assert not empty_modules, f"PBT modules without test_* functions: {empty_modules}"
    assert not plain_tests, (
        "Non-Hypothesis test functions inside tests/spec/pbt/ "
        "(move compliance controls to compliance/, self-tests to harness/, or unit tests to tests/): "
        f"{plain_tests}"
    )
    assert not untagged, (
        "PBT functions without @pytest.mark.spec_invariant "
        "(tag them or move internal parser/codec unit fuzzers to tests/): "
        f"{untagged}"
    )


def test_differential_modules_declare_per_test_spec_invariant_markers() -> None:
    """Every `differential/test_*.py` must ban `pytestmark` and tag every test with `spec_invariant`."""
    module_marks: list[str] = []
    disallowed_constructs: list[str] = []
    empty_modules: list[str] = []
    untagged: list[str] = []

    for path in sorted((_SPEC_DIR / "differential").glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if _module_assigns_pytestmark(tree):
            module_marks.append(path.name)
        disallowed_constructs.extend(_find_disallowed_test_constructs(tree, path.name))
        tests = _iter_top_level_tests(tree)
        if not tests:
            empty_modules.append(path.name)
        for node in tests:
            if not _has_spec_invariant_decorator(node):
                untagged.append(f"{path.name}::{node.name}")

    assert not module_marks, (
        "Do not use module-level `pytestmark` in tests/spec/differential/ "
        "(decorate each test function directly with @pytest.mark.spec_invariant): "
        f"{module_marks}"
    )
    assert not disallowed_constructs, (
        "Do not define Test* classes or Test* module bindings in tests/spec/differential/ "
        "(use top-level def/async def test_* functions): "
        f"{disallowed_constructs}"
    )
    assert (
        not empty_modules
    ), f"Differential modules without test_* functions: {empty_modules}"
    assert not untagged, (
        "Differential/linearizability tests without @pytest.mark.spec_invariant "
        "(tag them or move harness self-tests to tests/spec/harness/): "
        f"{untagged}"
    )


def test_harness_modules_are_meta_tests_only() -> None:
    """`harness/` must contain meta-tests only (no compliance, PBT, or `spec_invariant`-marked tests)."""
    disallowed_names: list[str] = []
    disallowed_constructs: list[str] = []
    tagged_tests: list[str] = []
    hypothesis_tests: list[str] = []

    for path in sorted((_SPEC_DIR / "harness").glob("test_*.py")):
        if path.name.endswith("_compliance.py") or path.name.startswith("test_pbt_"):
            disallowed_names.append(path.name)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        disallowed_constructs.extend(_find_disallowed_test_constructs(tree, path.name))
        for node in _iter_top_level_tests(tree):
            if _has_spec_invariant_decorator(node):
                tagged_tests.append(f"{path.name}::{node.name}")
            if _is_hypothesis_test(node):
                hypothesis_tests.append(f"{path.name}::{node.name}")

    assert not disallowed_names, f"Compliance/PBT modules must not live under tests/spec/harness/: {disallowed_names}"
    assert not disallowed_constructs, (
        "Do not define Test* classes or Test* module bindings in tests/spec/harness/: "
        f"{disallowed_constructs}"
    )
    assert not tagged_tests, (
        "Meta-tests in tests/spec/harness/ must not carry @pytest.mark.spec_invariant "
        "(move live compliance/differential tests to compliance/, pbt/, or differential/): "
        f"{tagged_tests}"
    )
    assert not hypothesis_tests, (
        "Hypothesis PBT functions must not live in tests/spec/harness/ "
        "(move to tests/spec/pbt/ or tests/): "
        f"{hypothesis_tests}"
    )
