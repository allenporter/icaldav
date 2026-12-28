"""Live pytest-marker collection, xfail traceability, op-kind coverage, and granularity ratchet.

Enforces that every spec invariant linked by an RFC registered in
`docs/rfcs/status/index.yaml` is exercised by at least one live compliance test
carrying `@pytest.mark.spec_invariant(...)`, that every `operation['kind']`
defined in `I-*.json` is exercised live (not only by offline JSON examples),
that markers only reference known invariant IDs with positional string
arguments, that no `production_grade` requirement depends on an `xfail`-marked
invariant test, and that RFC YAML `covers:` lists and `I-*.json` invariants
stay within granularity bounds.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import pytest
import yaml

from ..invariant_registry import (
    evaluate_raw,
    get_live_evaluated_op_kinds,
    record_live_op_kinds,
)
from ..oracle_policy import ICALDAV_SERVER_POLICY

REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
SPEC_DIR = Path(__file__).resolve().parent.parent
COMPLIANCE_DIR = SPEC_DIR / "compliance"
INVARIANTS_DIR = SPEC_DIR / "invariants"
RFC_STATUS_INDEX = REPO_ROOT / "docs" / "rfcs" / "status" / "index.yaml"
ALL_INVARIANT_IDS: frozenset[str] = frozenset(
    path.stem for path in INVARIANTS_DIR.glob("I-*.json")
)

# Granularity ratchet thresholds and legacy allowlists (tighten as #313 / #314 land).
MAX_SECTION_COVERS = 3
MAX_INVARIANT_OP_KINDS = 4

# Zero legacy oversized `covers:` buckets remain (#313).
LEGACY_OVERSIZED_COVERS: Mapping[str, int] = {}

# Zero legacy mixed-maturity shared invariants remain (#314).
LEGACY_MIXED_MATURITY_INVARIANTS: frozenset[str] = frozenset()

# Zero legacy high-fanout invariants remain (#314).
LEGACY_HIGH_FANOUT_INVARIANTS: Mapping[str, int] = {}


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
    """In-scope invariants, production-grade links, and unbacked implemented REQs from `index.yaml`."""

    in_scope_invariants: frozenset[str]
    production_grade_links: tuple[tuple[str, str], ...]
    unbacked_implemented_reqs: tuple[str, ...]


@dataclass(frozen=True)
class CollectedCoverage:
    """Collected marker coverage and any malformed `spec_invariant` marker errors."""

    by_id: dict[str, list[tuple[str, bool]]]
    marker_errors: tuple[str, ...]


def load_registered_rfc_scope(index_path: Path, repo_root: Path) -> RegisteredRfcScope:
    """Load in-scope invariants, `production_grade` links, and unbacked implemented REQs."""
    index_data = yaml.safe_load(index_path.read_text(encoding="utf-8")) or {}
    entries = index_data.get("groundtruth_rfcs") or []
    in_scope: set[str] = set()
    prod_links: list[tuple[str, str]] = []
    unbacked_implemented: list[str] = []

    for entry in entries:
        status_path = repo_root / str(entry["file"])
        doc = yaml.safe_load(status_path.read_text(encoding="utf-8")) or {}
        for section in doc.get("sections") or []:
            for req in section.get("requirements") or []:
                req_id = str(req["id"])
                is_prod = req.get("maturity") == "production_grade"
                invs = req.get("invariants") or []
                if req.get("status") == "implemented" and not invs:
                    unbacked_implemented.append(req_id)
                for inv_id in invs:
                    inv_str = str(inv_id)
                    in_scope.add(inv_str)
                    if is_prod:
                        prod_links.append((req_id, inv_str))

    return RegisteredRfcScope(
        in_scope_invariants=frozenset(in_scope),
        production_grade_links=tuple(prod_links),
        unbacked_implemented_reqs=tuple(unbacked_implemented),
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
    """Return malformed-marker, unknown-ID, unbacked-implemented, missing-test, and xfail violations."""
    violations = list(coverage.marker_errors)
    violations.extend(
        f"Implemented requirement {req_id} has no linked spec invariant (100% Spec % required)"
        for req_id in scope.unbacked_implemented_reqs
    )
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


def _check_capped_ratchet(
    observed: Mapping[str, int],
    legacy_caps: Mapping[str, int],
    *,
    max_allowed: int,
    allowlist_name: str,
    new_msg: str,
    growth_msg: str,
) -> list[str]:
    """Compare observed counts against a legacy cap map and flag new, grown, or stale items."""
    violations: list[str] = []
    for key, count in sorted(observed.items()):
        cap = legacy_caps.get(key)
        if cap is None:
            violations.append(
                new_msg.format(key=key, count=count, max_allowed=max_allowed)
            )
        elif count > cap:
            violations.append(growth_msg.format(key=key, cap=cap, count=count))
        elif count < cap:
            violations.append(
                f"Loose {allowlist_name} cap on {key!r} ({cap} > observed {count}): "
                f"lower the cap to {count} to tighten the ratchet."
            )
    for key in sorted(set(legacy_caps) - set(observed)):
        violations.append(
            f"Stale {allowlist_name} allowlist entry {key!r}: "
            "remove it to tighten the ratchet."
        )
    return violations


def _collect_yaml_granularity(
    index_path: Path,
    repo_root: Path,
) -> tuple[dict[str, int], set[str]]:
    """Collect oversized `covers:` counts and mixed-maturity invariant IDs from RFC YAMLs."""
    index_data = yaml.safe_load(index_path.read_text(encoding="utf-8")) or {}
    oversized_covers: dict[str, int] = {}
    inv_maturities: dict[str, set[str]] = {}

    for entry in index_data.get("groundtruth_rfcs") or []:
        doc = (
            yaml.safe_load((repo_root / str(entry["file"])).read_text(encoding="utf-8"))
            or {}
        )
        rfc_num = doc.get("rfc")
        for section in doc.get("sections") or []:
            covers = section.get("covers") or []
            if len(covers) > MAX_SECTION_COVERS:
                oversized_covers[f"RFC {rfc_num} §{section['id']}"] = len(covers)
            for req in section.get("requirements") or []:
                maturity = str(req.get("maturity", ""))
                for inv_id in req.get("invariants") or []:
                    inv_maturities.setdefault(str(inv_id), set()).add(maturity)

    mixed_invs = {
        inv_id
        for inv_id, maturities in inv_maturities.items()
        if "production_grade" in maturities and len(maturities) > 1
    }
    return oversized_covers, mixed_invs


def _collect_high_fanout_invariants(invariants_dir: Path) -> dict[str, int]:
    """Collect invariant IDs whose JSON examples span more than `MAX_INVARIANT_OP_KINDS`."""
    high_fanout: dict[str, int] = {}
    for inv_path in sorted(invariants_dir.glob("I-*.json")):
        data = json.loads(inv_path.read_text(encoding="utf-8"))
        examples = (data.get("positive_examples") or []) + (
            data.get("negative_examples") or []
        )
        kinds = {
            str(op["kind"])
            for ex in examples
            if isinstance(op := ex.get("operation"), dict) and op.get("kind")
        }
        if len(kinds) > MAX_INVARIANT_OP_KINDS:
            high_fanout[str(data["id"])] = len(kinds)
    return high_fanout


def find_granularity_violations(
    index_path: Path,
    repo_root: Path,
    invariants_dir: Path,
    *,
    legacy_oversized_covers: Mapping[str, int] = LEGACY_OVERSIZED_COVERS,
    legacy_mixed_maturity: frozenset[str] = LEGACY_MIXED_MATURITY_INVARIANTS,
    legacy_high_fanout: Mapping[str, int] = LEGACY_HIGH_FANOUT_INVARIANTS,
) -> list[str]:
    """Return granularity ratchet violations across RFC YAML covers and JSON invariants."""
    observed_covers, observed_mixed = _collect_yaml_granularity(index_path, repo_root)
    violations = _check_capped_ratchet(
        observed_covers,
        legacy_oversized_covers,
        max_allowed=MAX_SECTION_COVERS,
        allowlist_name="LEGACY_OVERSIZED_COVERS",
        new_msg="Oversized covers list on {key} ({count} > {max_allowed}): split into narrower per-feature sections (see #313).",
        growth_msg="Legacy covers list on {key} grew from {cap} to {count}: do not expand umbrella buckets (see #313).",
    )
    for inv_id in sorted(observed_mixed - legacy_mixed_maturity):
        violations.append(
            f"Invariant {inv_id} is shared across mixed production_grade and non-production_grade "
            "REQs: split into separate invariants (see #314)."
        )
    for inv_id in sorted(legacy_mixed_maturity - observed_mixed):
        violations.append(
            f"Stale LEGACY_MIXED_MATURITY_INVARIANTS allowlist entry {inv_id!r}: "
            "remove it to tighten the ratchet."
        )
    violations.extend(
        _check_capped_ratchet(
            _collect_high_fanout_invariants(invariants_dir),
            legacy_high_fanout,
            max_allowed=MAX_INVARIANT_OP_KINDS,
            allowlist_name="LEGACY_HIGH_FANOUT_INVARIANTS",
            new_msg='High-fanout invariant {key} has {count} > {max_allowed} operation["kind"] branches: split into focused invariants (see #314).',
            growth_msg='Legacy high-fanout invariant {key} grew from {cap} to {count} operation["kind"] branches: do not expand multi-purpose invariants (see #314).',
        )
    )
    return violations


def test_rfc_rule_and_invariant_granularity_ratchet() -> None:
    """No new coarse `covers:` buckets, mixed-maturity invariants, or high-fanout specs."""
    violations = find_granularity_violations(
        RFC_STATUS_INDEX, REPO_ROOT, INVARIANTS_DIR
    )
    assert not violations, "\n".join(violations)


def load_expected_invariant_op_kinds(
    invariants_dir: Path,
) -> dict[str, tuple[str, frozenset[str]]]:
    """Map each invariant `check` name to `(invariant_id, expected_op_kinds)`."""
    expected: dict[str, tuple[str, frozenset[str]]] = {}
    for inv_path in sorted(invariants_dir.glob("I-*.json")):
        data = json.loads(inv_path.read_text(encoding="utf-8"))
        examples = (data.get("positive_examples") or []) + (
            data.get("negative_examples") or []
        )
        kinds = frozenset(
            str(op["kind"])
            for ex in examples
            if isinstance(op := ex.get("operation"), dict) and op.get("kind")
        )
        if kinds:
            check_name = str(data["check"])
            inv_id = str(data["id"])
            if check_name in expected:
                prev_id = expected[check_name][0]
                raise ValueError(
                    f"Duplicate invariant check {check_name!r} in {prev_id} and {inv_id}"
                )
            expected[check_name] = (inv_id, kinds)
    return expected


def find_missing_live_op_kinds(
    expected_by_check: Mapping[str, tuple[str, frozenset[str]]],
    observed_pairs: frozenset[tuple[str, str]],
) -> list[str]:
    """Return violations for any `I-*.json` `operation['kind']` never exercised live."""
    observed_by_check: dict[str, set[str]] = {}
    for check_name, kind in observed_pairs:
        observed_by_check.setdefault(check_name, set()).add(kind)

    violations: list[str] = []
    for check_name, (inv_id, expected_kinds) in sorted(
        expected_by_check.items(), key=lambda item: item[1][0]
    ):
        missing = sorted(expected_kinds - observed_by_check.get(check_name, set()))
        if missing:
            violations.append(
                f"Invariant {inv_id} ({check_name}) has operation['kind'] branch(es) "
                f"never exercised by live compliance tests: {', '.join(missing)}"
            )
    return violations


def test_live_compliance_exercises_every_invariant_op_kind(
    request: pytest.FixtureRequest,
) -> None:
    """Every `operation['kind']` defined in `I-*.json` is exercised by live tests."""
    if is_filtered_run(request.config):
        raise pytest.skip.Exception(
            "Filtered test run (-k/-m/--deselect/nodeid): run tests/spec/ or ./script/test to verify live operation-kind coverage."
        )

    required_files = sorted(p.name for p in COMPLIANCE_DIR.glob("test_*_compliance.py"))
    collected_files = {item.path.name for item in request.session.items}
    missing_files = [name for name in required_files if name not in collected_files]
    if missing_files:
        raise pytest.skip.Exception(
            f"Partial test run missing {', '.join(missing_files)}: "
            "run tests/spec/ or ./script/test to verify live operation-kind coverage."
        )

    # Under pytest-xdist each worker only runs a slice of compliance tests; the
    # controller validates the merged union across all workers in pytest_sessionfinish.
    if hasattr(request.config, "workerinput"):
        return

    expected = load_expected_invariant_op_kinds(INVARIANTS_DIR)
    assert expected, "Expected at least one invariant with operation['kind'] branches"
    violations = find_missing_live_op_kinds(expected, get_live_evaluated_op_kinds())
    assert not violations, "\n".join(violations)


def is_filtered_run(config: pytest.Config) -> bool:
    """Return True when pytest was invoked with a test-selection filter."""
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
    if is_filtered_run(request.config):
        raise pytest.skip.Exception(
            "Filtered test run (-k/-m/--deselect/nodeid): run tests/spec/ or ./script/test to verify live invariant collection."
        )

    scope = load_registered_rfc_scope(RFC_STATUS_INDEX, REPO_ROOT)
    assert scope.in_scope_invariants, "Expected at least one in-scope RFC invariant"

    required_files = sorted(p.name for p in COMPLIANCE_DIR.glob("test_*_compliance.py"))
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
    assert scope.unbacked_implemented_reqs == ()


def test_unbacked_implemented_req_fails_coverage_gate(tmp_path: Path) -> None:
    """`implemented` REQs with omitted or empty `invariants` fail; partial/pending ones do not."""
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
      - id: REQ-4918-9-2
        status: implemented
        maturity: prototype
        invariants: []
      - id: REQ-4918-9-3
        status: partially_implemented
        maturity: prototype
      - id: REQ-4918-9-4
        status: not_implemented
        maturity: not_implemented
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
    assert scope.unbacked_implemented_reqs == ("REQ-4918-9-1", "REQ-4918-9-2")
    violations = find_coverage_violations(
        scope,
        CollectedCoverage(by_id={}, marker_errors=()),
        known_invariant_ids=frozenset(),
    )
    assert len(violations) == 2
    assert "REQ-4918-9-1" in violations[0]
    assert "REQ-4918-9-2" in violations[1]
    assert all("no linked spec invariant" in v for v in violations)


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
        unbacked_implemented_reqs=(),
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
        unbacked_implemented_reqs=(),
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
        unbacked_implemented_reqs=(),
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
        unbacked_implemented_reqs=(),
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
        unbacked_implemented_reqs=(),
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
        unbacked_implemented_reqs=(),
    )
    coverage = collect_invariant_coverage([item])
    violations = find_coverage_violations(
        scope, coverage, known_invariant_ids=frozenset({"I-SYNC-001"})
    )
    assert len(violations) == 1
    assert "I-BAD-999" in violations[0]
    assert "Unknown invariant ID" in violations[0]


def _write_minimal_granularity_fixture(
    tmp_path: Path,
    yaml_body: str,
    invariant_docs: Mapping[str, dict[str, Any]],
) -> tuple[Path, Path]:
    status_dir = tmp_path / "docs" / "rfcs" / "status"
    status_dir.mkdir(parents=True)
    (status_dir / "rfc4918.yaml").write_text(yaml_body, encoding="utf-8")
    index_path = status_dir / "index.yaml"
    index_path.write_text(
        """\
groundtruth_rfcs:
  - file: "docs/rfcs/status/rfc4918.yaml"
    local_txt: "docs/rfcs/rfc4918.txt"
    rfc: 4918
    title: "WebDAV"
""",
        encoding="utf-8",
    )
    inv_dir = tmp_path / "invariants"
    inv_dir.mkdir()
    for inv_id, doc in invariant_docs.items():
        (inv_dir / f"{inv_id}.json").write_text(json.dumps(doc), encoding="utf-8")
    return index_path, inv_dir


def test_granularity_ratchet_rejects_new_oversized_covers(tmp_path: Path) -> None:
    """A new section with >3 `covers:` entries fails the granularity ratchet."""
    index_path, inv_dir = _write_minimal_granularity_fixture(
        tmp_path,
        """\
rfc: 4918
sections:
  - id: "9.1"
    covers: ["9.1.1", "9.1.2", "9.1.3", "9.1.4"]
    requirements: []
""",
        {},
    )
    violations = find_granularity_violations(
        index_path,
        tmp_path,
        inv_dir,
        legacy_oversized_covers={},
        legacy_mixed_maturity=frozenset(),
        legacy_high_fanout={},
    )
    assert len(violations) == 1
    assert "Oversized covers list on RFC 4918 §9.1" in violations[0]


def test_granularity_ratchet_rejects_mixed_maturity_and_high_fanout(
    tmp_path: Path,
) -> None:
    """A new mixed-maturity shared invariant or >4-kind invariant fails the ratchet."""
    index_path, inv_dir = _write_minimal_granularity_fixture(
        tmp_path,
        """\
rfc: 4918
sections:
  - id: "9.1"
    requirements:
      - id: REQ-4918-9.1-1
        maturity: production_grade
        invariants: ["I-DEMO-001"]
      - id: REQ-4918-9.1-2
        maturity: prototype
        invariants: ["I-DEMO-001"]
""",
        {
            "I-DEMO-001": {
                "id": "I-DEMO-001",
                "positive_examples": [
                    {"operation": {"kind": f"k{i}"}} for i in range(5)
                ],
                "negative_examples": [],
            }
        },
    )
    violations = find_granularity_violations(
        index_path,
        tmp_path,
        inv_dir,
        legacy_oversized_covers={},
        legacy_mixed_maturity=frozenset(),
        legacy_high_fanout={},
    )
    assert len(violations) == 2
    assert any("mixed production_grade" in v for v in violations)
    assert any("High-fanout invariant I-DEMO-001" in v for v in violations)


def test_granularity_ratchet_flags_stale_allowlist_entries(tmp_path: Path) -> None:
    """Allowlist entries must be removed once legacy violations are resolved."""
    index_path, inv_dir = _write_minimal_granularity_fixture(
        tmp_path,
        "rfc: 4918\nsections: []\n",
        {},
    )
    violations = find_granularity_violations(
        index_path,
        tmp_path,
        inv_dir,
        legacy_oversized_covers={"RFC 4918 §9.10": 25},
        legacy_mixed_maturity=frozenset({"I-ACL-001"}),
        legacy_high_fanout={"I-CALPROP-001": 8},
    )
    assert len(violations) == 3
    assert all("Stale" in v for v in violations)


@pytest.mark.parametrize(
    ("cap", "expected_fragment"),
    [
        (4, "grew from 4 to 5"),
        (6, "lower the cap to 5"),
    ],
    ids=["growth", "loose-cap"],
)
def test_granularity_ratchet_enforces_exact_legacy_caps(
    tmp_path: Path,
    cap: int,
    expected_fragment: str,
) -> None:
    """Legacy caps reject both expansion (`count > cap`) and loose caps (`count < cap`)."""
    index_path, inv_dir = _write_minimal_granularity_fixture(
        tmp_path,
        """\
rfc: 4918
sections:
  - id: "9.1"
    covers: ["9.1.1", "9.1.2", "9.1.3", "9.1.4", "9.1.5"]
    requirements: []
""",
        {},
    )
    violations = find_granularity_violations(
        index_path,
        tmp_path,
        inv_dir,
        legacy_oversized_covers={"RFC 4918 §9.1": cap},
        legacy_mixed_maturity=frozenset(),
        legacy_high_fanout={},
    )
    assert len(violations) == 1
    assert expected_fragment in violations[0]


def test_find_missing_live_op_kinds_detects_untested_branch() -> None:
    """Any `operation['kind']` defined in `I-*.json` without a live call fails the gate."""
    expected = {
        "demo_check": ("I-DEMO-001", frozenset({"alpha", "beta"})),
    }
    violations = find_missing_live_op_kinds(
        expected, frozenset({("demo_check", "alpha")})
    )
    assert len(violations) == 1
    assert "I-DEMO-001" in violations[0]
    assert "beta" in violations[0]


def test_record_live_op_kinds_ignores_calls_outside_context() -> None:
    """Only `evaluate_raw` calls inside `record_live_op_kinds()` are recorded."""
    recorded: set[tuple[str, str]] = set()
    evaluate_raw(
        "mkcol_creation_and_access",
        policy=ICALDAV_SERVER_POLICY,
        operation={"kind": "create"},
        response={"status": 201, "cache_control": "no-store"},
        after={"exists": True},
    )
    assert ("mkcol_creation_and_access", "create") not in recorded
    with record_live_op_kinds(sink=recorded):
        evaluate_raw(
            "mkcol_creation_and_access",
            policy=ICALDAV_SERVER_POLICY,
            operation={"kind": "create"},
            response={"status": 201, "cache_control": "no-store"},
            after={"exists": True},
        )
    assert ("mkcol_creation_and_access", "create") in recorded
