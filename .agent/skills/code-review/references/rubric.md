# Code Review Rubric & Report Template

Score each dimension from 0 to 2 (10 points total). **Ship bar: 9–10 with no
`0`s.**

## Five-Point Grading Rubric

| Dimension | 0 (Needs Rework) | 1 (Acceptable, Gaps Remain) | 2 (Ship-Ready) |
| :--- | :--- | :--- | :--- |
| **1. Correctness, RFC & Security Safety** | Bug, RFC/spec violation, fail-open auth/ACL, race condition, or unsafe untrusted-input path | Works for main path; minor edge case or error-contract gap | Sound across RFC requirements, error/precondition codes, concurrency, and untrusted input |
| **2. Architectural Fit & Layering** | Breaks layer boundaries (`server/` -> `xml.etree`, `store/` -> `aiohttp`/`xml.etree`), introduces parallel hierarchies, returns `Result \| web.Response` unions, exposes competing APIs, or papers over flawed abstractions | Mostly right layer, with a misplaced helper, unnecessary callback indirection, magic sentinel key, or type-widening hack (`Any`) | Respects all layer boundaries, extends existing models cleanly with single cohesive return types and tight types, and exposes one cohesive public API |
| **3. Simplicity & Diff Tightness** | Speculative "last 10%" bloat, over-engineered locking, speculative `isinstance(..., bool)` guards, hot-path regressions, dead branches, suppressions (`# type: ignore`/`# noqa`), `C901 > 8`, or oversized/bundled multi-concern PRs (e.g., unrelated xfail batches) that should be split | Tight overall with minor simplifiable code, repetitive boilerplate that can be collapsed, unnecessary default arguments, or gratuitous signature churn | Minimal, idiomatic 90%-solution diff reusing stdlib/`aiohttp`/`ical` primitives with zero suppressions and clean control flow |
| **4. Docstrings & PR Context** | Leaks internal mechanics, decorative AI-slop banners, repeated version/issue boilerplate, or diff-only symbol-dump PR description | Mostly clear; minor docstring weeds or thin PR rationale | Plain-English contracts in docstrings, single inline *why* comments, and plain-English PR description explaining context and rationale |
| **5. Test Quality & Proportionality** | Missing tests, silent wire normalization, pytest `monkeypatch` or patching private internals, conditional test bodies, or bloated/slow low-ROI tests | Good coverage but slightly verbose, slow, or overlapping | Fast, focused, proportional tests in matching modules asserting exact observable behavior |

## Report Template

```markdown
# Code Review Report

**Scope**: <PR or branch/files reviewed>
**Overall Score**: <X>/10 — <SHIP | REVISE>

## High-Level Summary
<1–3 plain-English sentences explaining what the change does, why it is needed, and the key behavioral impact.>

## Rubric Breakdown

| Dimension | Score | Notes |
| :--- | :---: | :--- |
| 1. Correctness, RFC & Security Safety | /2 | |
| 2. Architectural Fit & Layering | /2 | |
| 3. Simplicity & Diff Tightness | /2 | |
| 4. Docstrings & PR Context | /2 | |
| 5. Test Quality & Proportionality | /2 | |

## Verification
- Lint / types / architecture / RFC coverage: <PASS/FAIL>
- Tests / CI checks: <PASS/FAIL + summary>
- Diff minimalism & split check: <Can 20–30% be cut/simplified? Should this PR be split? Answer explicitly.>

## Blocking Findings
1. ...

## High-Signal Non-Blocking Findings
1. ...

## Deferred / Skipped
1. ...
```
