"""Live pytest-marker collection and xfail traceability gate for registered RFCs.

Enforces that every spec invariant linked by an RFC registered in
`docs/rfcs/status/index.yaml` is exercised by at least one live compliance test
carrying `@pytest.mark.spec_invariant(...)`, that markers only reference known
invariant IDs with positional string arguments, and that no `production_grade`
requirement depends on an `xfail`-marked invariant test.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SPEC_DIR = Path(__file__).resolve().parent
INVARIANTS_DIR = SPEC_DIR / "invariants"
RFC_STATUS_INDEX = REPO_ROOT / "docs" / "rfcs" / "status" / "index.yaml"
ALL_INVARIANT_IDS: frozenset[str] = frozenset(
    path.stem for path in INVARIANTS_DIR.glob("I-*.json")
)


class _MarkLike(Protocol):
    """Minimal subset of `pytest.Mark` inspected by the coverage gate."""

    @property
    def name(self) -> str: ...

    @property
    def args(self) -> tuple[Any, ...]: ...

    @property
    def kwargs(self) -> Mapping[str, Any]: ...


class _MarkedItem(Protocol):
    """Minimal subset of `pytest.Item` inspected by the coverage gate."""

    @property
    def nodeid(self) -> str: ...

    def iter_markers(self, name: str | None = None) -> Iterable[_MarkLike]: ...

    def get_closest_marker(self, name: str) -> _MarkLike | None: ...


@dataclass(frozen=True)
class RegisteredRfcScope:
    """In-scope invariants and production-grade links loaded from `index.yaml`."""

    in_scope_invariants: frozenset[str]
    production_grade_links: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class CollectedCoverage:
    """Collected marker coverage and any malformed `spec_invariant` marker errors."""

    by_id: dict[str, list[tuple[str, bool]]]
    marker_errors: tuple[str, ...]


def load_registered_rfc_scope(index_path: Path, repo_root: Path) -> RegisteredRfcScope:
    """Load in-scope invariants and `production_grade` REQ links from `index.yaml`."""
    index_data = yaml.safe_load(index_path.read_text(encoding="utf-8")) or {}
    entries = index_data.get("groundtruth_rfcs") or []
    in_scope: set[str] = set()
    prod_links: list[tuple[str, str]] = []

    for entry in entries:
        status_path = repo_root / str(entry["file"])
        doc = yaml.safe_load(status_path.read_text(encoding="utf-8")) or {}
        for section in doc.get("sections") or []:
            for req in section.get("requirements") or []:
                req_id = str(req["id"])
                is_prod = req.get("maturity") == "production_grade"
                for inv_id in req.get("invariants") or []:
                    inv_str = str(inv_id)
                    in_scope.add(inv_str)
                    if is_prod:
                        prod_links.append((req_id, inv_str))

    return RegisteredRfcScope(
        in_scope_invariants=frozenset(in_scope),
        production_grade_links=tuple(prod_links),
    )


def _record_item_markers(
    item: _MarkedItem,
    by_id: dict[str, list[tuple[str, bool]]],
    marker_errors: list[str],
) -> None:
    is_skipped = item.get_closest_marker("skip") is not None
    is_xfail = item.get_closest_marker("xfail") is not None
    for marker in item.iter_markers(name="spec_invariant"):
        if not marker.args or marker.kwargs:
            marker_errors.append(
                f"Invalid @pytest.mark.spec_invariant on {item.nodeid}: "
                "pass one or more positional invariant ID strings (no keyword args)"
            )
            continue
        if is_skipped:
            continue
        for arg in marker.args:
            by_id.setdefault(str(arg), []).append((item.nodeid, is_xfail))


def collect_invariant_coverage(items: Iterable[_MarkedItem]) -> CollectedCoverage:
    """Map each marked invariant ID to `(nodeid, is_xfail)` pairs and collect marker errors."""
    by_id: dict[str, list[tuple[str, bool]]] = {}
    marker_errors: list[str] = []
    for item in items:
        _record_item_markers(item, by_id, marker_errors)
    return CollectedCoverage(by_id=by_id, marker_errors=tuple(marker_errors))


def find_coverage_violations(
    scope: RegisteredRfcScope,
    coverage: CollectedCoverage,
    *,
    known_invariant_ids: frozenset[str] = ALL_INVARIANT_IDS,
) -> list[str]:
    """Return malformed-marker, unknown-ID, missing-test, and production-grade-xfail violations."""
    violations = list(coverage.marker_errors)
    violations.extend(
        f"Unknown invariant ID {inv_id!r} in @pytest.mark.spec_invariant on: "
        f"{', '.join(nodeid for nodeid, _ in coverage.by_id[inv_id])}"
        for inv_id in sorted(set(coverage.by_id) - known_invariant_ids)
    )
    violations.extend(
        f"In-scope invariant {inv_id} has 0 live tests marked with @pytest.mark.spec_invariant"
        for inv_id in sorted(scope.in_scope_invariants)
        if not coverage.by_id.get(inv_id)
    )
    for req_id, inv_id in scope.production_grade_links:
        xfailed_nodes = [
            nodeid for nodeid, is_xfail in coverage.by_id.get(inv_id, []) if is_xfail
        ]
        if xfailed_nodes:
            violations.append(
                f"production_grade requirement {req_id} links to {inv_id} with xfail live test(s): "
                f"{', '.join(xfailed_nodes)}"
            )
    return violations


def _is_filtered_run(config: pytest.Config) -> bool:
    return bool(
        config.option.keyword
        or config.option.markexpr
        or config.option.deselect
        or any("::" in arg for arg in config.args)
    )


def test_registered_rfc_invariants_have_live_tests(
    request: pytest.FixtureRequest,
) -> None:
    """Every in-scope RFC invariant has live tests and no production_grade xfails."""
    # Raise pytest.skip.Exception directly; ty 0.0.99 mis-infers pytest 8.4.1's _WithException on pytest.skip.
    if _is_filtered_run(request.config):
        raise pytest.skip.Exception(
            "Filtered test run (-k/-m/--deselect/nodeid): run tests/spec/ or ./script/test to verify live invariant collection."
        )

    scope = load_registered_rfc_scope(RFC_STATUS_INDEX, REPO_ROOT)
    assert scope.in_scope_invariants, "Expected at least one in-scope RFC invariant"

    required_files = sorted(
        p.name for p in SPEC_DIR.glob("test_caldav_*_compliance.py")
    )
    assert required_files, "Expected at least one test_caldav_*_compliance.py file"
    required_set = set(required_files)
    compliance_items = [
        item for item in request.session.items if item.path.name in required_set
    ]
    collected_files = {item.path.name for item in compliance_items}
    missing_files = [name for name in required_files if name not in collected_files]
    if missing_files:
        raise pytest.skip.Exception(
            f"Partial test run missing {', '.join(missing_files)}: "
            "run tests/spec/ or ./script/test to verify live invariant collection."
        )

    # Runtime pytest.skip()/pytest.xfail() inside bodies are caught by script/check-rfc-coverage.
    coverage = collect_invariant_coverage(compliance_items)
    violations = find_coverage_violations(scope, coverage)
    assert not violations, "\n".join(violations)


@dataclass(frozen=True)
class _FakeMarker:
    """Lightweight stand-in for `pytest.Mark` in unit tests."""

    name: str
    args: tuple[Any, ...] = ()
    kwargs: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class _FakeItem:
    """Lightweight stand-in for `pytest.Item` in unit tests."""

    nodeid: str
    markers: tuple[_FakeMarker, ...]

    def iter_markers(self, name: str | None = None) -> Iterable[_MarkLike]:
        return [m for m in self.markers if name is None or m.name == name]

    def get_closest_marker(self, name: str) -> _MarkLike | None:
        return next((m for m in self.markers if m.name == name), None)


def test_load_registered_rfc_scope_reads_groundtruth_rfcs(tmp_path: Path) -> None:
    """Loads `invariants` and distinguishes `production_grade` links from `prototype`."""
    status_dir = tmp_path / "docs" / "rfcs" / "status"
    status_dir.mkdir(parents=True)
    (status_dir / "rfc4918.yaml").write_text(
        """\
rfc: 4918
sections:
  - id: "9"
    requirements:
      - id: REQ-4918-9-1
        status: implemented
        maturity: production_grade
        invariants: ["I-PRECOND-001"]
      - id: REQ-4918-9-2
        status: partially_implemented
        maturity: prototype
        invariants: ["I-LOCK-003"]
""",
        encoding="utf-8",
    )
    index_path = status_dir / "index.yaml"
    index_path.write_text(
        """\
groundtruth_rfcs:
  - file: "docs/rfcs/status/rfc4918.yaml"
    local_txt: "docs/rfcs/rfc4918.txt"
    rfc: 4918
    title: "HTTP Extensions for WebDAV"
""",
        encoding="utf-8",
    )

    scope = load_registered_rfc_scope(index_path, tmp_path)
    assert scope.in_scope_invariants == frozenset({"I-PRECOND-001", "I-LOCK-003"})
    assert scope.production_grade_links == (("REQ-4918-9-1", "I-PRECOND-001"),)


def test_collect_invariant_coverage_supports_multiple_args_and_stacked_markers() -> (
    None
):
    """Multi-argument and stacked `@pytest.mark.spec_invariant` decorators are all recorded."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_multi",
        markers=(
            _FakeMarker("spec_invariant", ("I-SYNC-001", "I-SYNC-002")),
            _FakeMarker("spec_invariant", ("I-SYNC-003",)),
            _FakeMarker("xfail"),
        ),
    )
    coverage = collect_invariant_coverage([item])
    assert coverage.marker_errors == ()
    assert coverage.by_id == {
        "I-SYNC-001": [("tests/spec/test_demo.py::test_multi", True)],
        "I-SYNC-002": [("tests/spec/test_demo.py::test_multi", True)],
        "I-SYNC-003": [("tests/spec/test_demo.py::test_multi", True)],
    }


@pytest.mark.parametrize(
    "marker",
    [
        _FakeMarker("spec_invariant", ()),
        _FakeMarker("spec_invariant", (), {"ids": "I-SYNC-001"}),
    ],
    ids=["empty-args", "kwarg-ids"],
)
def test_find_coverage_violations_rejects_malformed_marker_usage(
    marker: _FakeMarker,
) -> None:
    """Empty or keyword-arg `@pytest.mark.spec_invariant` usage fails loudly."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_bad_marker",
        markers=(marker,),
    )
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset(),
        production_grade_links=(),
    )
    coverage = collect_invariant_coverage([item])
    violations = find_coverage_violations(
        scope, coverage, known_invariant_ids=frozenset({"I-SYNC-001"})
    )
    assert len(violations) == 1
    assert "Invalid @pytest.mark.spec_invariant" in violations[0]


def test_skipped_test_does_not_satisfy_live_invariant_coverage() -> None:
    """A test marked `@pytest.mark.skip` cannot satisfy live coverage for an invariant."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_skipped",
        markers=(
            _FakeMarker("spec_invariant", ("I-SYNC-001",)),
            _FakeMarker("skip"),
        ),
    )
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset({"I-SYNC-001"}),
        production_grade_links=(),
    )
    coverage = collect_invariant_coverage([item])
    violations = find_coverage_violations(
        scope, coverage, known_invariant_ids=frozenset({"I-SYNC-001"})
    )
    assert len(violations) == 1
    assert "I-SYNC-001" in violations[0]
    assert "0 live tests" in violations[0]


def test_find_coverage_violations_detects_missing_live_test() -> None:
    """An in-scope invariant with 0 collected tests fails the gate."""
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset({"I-SYNC-001"}),
        production_grade_links=(("REQ-6578-3-1", "I-SYNC-001"),),
    )
    violations = find_coverage_violations(
        scope,
        CollectedCoverage(by_id={}, marker_errors=()),
        known_invariant_ids=frozenset({"I-SYNC-001"}),
    )
    assert len(violations) == 1
    assert "I-SYNC-001" in violations[0]
    assert "0 live tests" in violations[0]


def test_find_coverage_violations_detects_xfail_on_production_grade() -> None:
    """A production_grade requirement linked to an xfailed live test fails the gate."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_xfailed",
        markers=(
            _FakeMarker("spec_invariant", ("I-SYNC-001",)),
            _FakeMarker("xfail"),
        ),
    )
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset({"I-SYNC-001"}),
        production_grade_links=(("REQ-6578-3-1", "I-SYNC-001"),),
    )
    coverage = collect_invariant_coverage([item])
    violations = find_coverage_violations(
        scope, coverage, known_invariant_ids=frozenset({"I-SYNC-001"})
    )
    assert len(violations) == 1
    assert "REQ-6578-3-1" in violations[0]
    assert "xfail" in violations[0]


def test_find_coverage_violations_allows_xfail_on_prototype() -> None:
    """An xfailed live test does not fail when no production_grade REQ links to it."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_xfailed",
        markers=(
            _FakeMarker("spec_invariant", ("I-LOCK-003",)),
            _FakeMarker("xfail"),
        ),
    )
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset({"I-LOCK-003"}),
        production_grade_links=(),
    )
    coverage = collect_invariant_coverage([item])
    assert (
        find_coverage_violations(
            scope, coverage, known_invariant_ids=frozenset({"I-LOCK-003"})
        )
        == []
    )


def test_find_coverage_violations_detects_unknown_invariant_id() -> None:
    """A typo or unknown invariant ID in @pytest.mark.spec_invariant fails the gate."""
    item = _FakeItem(
        nodeid="tests/spec/test_demo.py::test_typo",
        markers=(_FakeMarker("spec_invariant", ("I-BAD-999",)),),
    )
    scope = RegisteredRfcScope(
        in_scope_invariants=frozenset(),
        production_grade_links=(),
    )
    coverage = collect_invariant_coverage([item])
    violations = find_coverage_violations(
        scope, coverage, known_invariant_ids=frozenset({"I-SYNC-001"})
    )
    assert len(violations) == 1
    assert "I-BAD-999" in violations[0]
    assert "Unknown invariant ID" in violations[0]
