# Clean-Room Specification & Differential Verification (`tests/spec/`)

This directory contains `icaldav`'s clean-room RFC verification harness:

- **`invariants/I-*.json`** — Machine-checkable protocol invariants grounded in verbatim, line-pinned quotes from `docs/rfcs/rfc*.txt`, each paired with positive and negative canary examples.
- **`oracle_policy.py`** — Explicit `StrEnum` policy modes (`PolicyConfig`) for RFC-allowed variations (`SHOULD`/`SHOULD NOT`/`MAY`) and RFC-silent/ambiguous choices.
- **`predicates/` & `invariant_registry.py`** — Executable predicates evaluated against both synthetic canary examples (`test_invariants.py`) and live wire traces (`test_caldav_*_compliance.py`).
- **`caldav_bridge.py`** — Zero-fixup live HTTP/XML bridge (`CalDavWireBridge`, `parse_multistatus_verbatim`) running against `CalDavRouter` on both `memory` and `sqlite` backends.
- **`reference_oracle.py`** — Pure-Python reference CalDAV/WebDAV state machine (`ReferenceCalDavOracle`) for stateful differential and concurrent linearizability testing.

---

## How the Verification Pipeline Works

Every normative RFC requirement flows through four stages:

1. **RFC Text → Tracked Requirements (`docs/rfcs/status/rfc*.yaml`)**: Every normative section (`MUST`/`SHALL`/`REQUIRED`) in the mirrored RFCs (`docs/rfcs/rfc*.txt`) is accounted for, linked to invariants, and graded (`prototype` vs `production_grade`).
2. **Requirements → Clean-Room Invariants & Predicates (`invariants/I-*.json`, `predicates/*.py`)**: Each predicate acts as an independent "judge" of protocol compliance. Predicates are tested **without touching `icaldav`** using synthetic JSON `positive_examples` (fake good server responses that must pass with 0 violations) and `negative_examples` (fake broken server responses that must fail with ≥ 1 violation).
3. **Predicates → Live & Randomized Drivers (`test_caldav_*_compliance.py`, `test_differential_oracle.py`, `test_hypothesis_pbt.py`, `test_concurrent_linearizability.py`)**: Real HTTP/XML requests hit `icaldav` through the zero-fixup bridge, and raw wire outputs are evaluated by the predicates or compared in lockstep against `ReferenceCalDavOracle`.
4. **Defect Burndown (`icaldav/`)**: Confirmed server bugs are tracked as `@pytest.mark.xfail(strict=True)` until fixed; a requirement may only become `production_grade` once all linked invariants pass without `xfail`.

---

## Trust Model: The Three Seams & Blind-Spot Finding

Predicates and test harnesses are code too — bugs in the verification layer can silently rubber-stamp a broken server. We organize blind-spot detection around **three seams**, separating what is **mechanically enforced** from what **irreducibly requires human or adversarial agent review**:

| Seam | Core Risk | Mechanically Gated / Ratcheted | Requires Human / Adversarial Review | Known Technical Gaps & Direction |
| :--- | :--- | :--- | :--- | :--- |
| **(a) RFC → Predicate** | Predicate misunderstands the RFC, has dead branches, or has no-op policy knobs | • `verify_citation()` pins every quote byte-for-byte to `docs/rfcs/rfc*.txt`<br>• `test_invariants.py` checks every `PolicyConfig` option pair flips a verdict on some example<br>• `./script/check-predicate-quality --ratchet` deletes each violation check via AST mutation to flag `uncovered` and `masked` checks (new modules capped at `0` uncovered) | • Translating English RFC prose into formal logic (no script or theorem prover can prove English prose equivalence)<br>• Checking `covers:` / `non_applicable_sections` clause honesty | • Existing modules still have uncovered/masked checks being burned down via the ratchet<br>• Dense combinatorial cores (`acl.py`, `lock_enforcement.py`, `precond.py`) are candidates for selective SMT/Z3 modeling or operator-level mutation testing (we intentionally avoid trying to formally prove XML/HTTP string parsing) |
| **(b) Live Server → Predicate** | Bridge hides wire bugs, or a live test passes misspelled/missing dict keys so checks silently skip | • Zero-fixup bridge self-tested with negative wire canaries (`test_caldav_bridge.py`)<br>• `./script/check-predicate-quality --ratchet` tracks keys read by each predicate and flags unused literal dict keys passed to `evaluate_raw(...)` (new compliance files capped at `0`) | • Auditing bridge helpers for silent normalization<br>• Checking that test-input validation errors raise `ValueError` instead of masquerading as RFC violation strings | • Unused-key auditing catches *extra/typo* literal keys, not *omitted optional* keys or dicts assembled in helper variables; long-term fix is typed input schemas per predicate |
| **(c) Live Inputs & Scenarios** | Hand-written tests only exercise happy paths and miss nasty multi-step or combinatorial inputs | • `./script/check-rfc-coverage` enforces `@pytest.mark.spec_invariant(...)` live coverage on every in-scope invariant and blocks `production_grade` on `xfail`<br>• `Diff/PBT` column in `./script/check-rfc-coverage --details` tracks which requirements have Hypothesis, differential oracle, or linearizability backing | • Auditing the Phase 3 input matrix (methods, resource kinds, auth/ACL roles, realistic iCalendar edge cases) via `.agent/skills/spec-verification/references/rubric.md`<br>• Deciding which rules are static (hand-written tests suffice) vs. stateful/evaluators (need randomized fuzzing) | • Core CRUD/ETag/sync/copy-move/ACL-eval have randomized differential tests, while `calendar-query` time-range/filter evaluators, locks, and live ACL enforcement still rely mostly on hand-written scenarios |

### How Ratchets Work
Rather than blocking work to rewrite all existing predicates at once, we lock baseline caps in `script/check-predicate-quality` (`_UNCOVERED_RATCHET`, `_UNUSED_LIVE_KEY_RATCHET`) and run `./script/check-predicate-quality --ratchet` in `script/lint` and CI:
- **New modules / compliance files** must start at **`0`** uncovered checks and **`0`** unused live keys.
- **Existing modules** cannot regress above their cap; when a PR burns down uncovered checks, the script prints a `TIP:` prompting you to tighten the cap downward.

### Quick-Start Audit Commands
Run these first in any new session to see the exact state of all tracked gaps:

```bash
./script/check-rfc-coverage --details          # RFC maturity, unbacked REQs, and Diff/PBT gaps
./script/check-predicate-quality --ratchet     # Predicate check kill rate, uncovered sites, unused live keys
./script/check-predicate-quality --module calprop --details  # Line-by-line gaps for one predicate module
./script/test tests/spec/test_invariants.py    # Fast (<1s) JSON canary + policy-sensitivity suite
```

---

## Principles of a Good Reference Oracle

A reference oracle is an **executable specification**, not a second copy of the production implementation. Follow these principles when designing or extending one:

### 1. Optimize for Auditable Correctness, Not Performance
- Production code must optimize for persistence, I/O, latency, memory, concurrency, caching, indexes, and wire framing. Every optimization adds state-machine complexity where bugs hide.
- A reference oracle optimizes for **one thing only: obvious correctness**. It should be single-threaded, in-memory, intentionally $O(N)$ or $O(N^2)$, and recompute answers from scratch rather than maintaining clever incremental state.
- **Rule of thumb:** If a bug in the oracle is hard to spot by reading 20 lines of code, the oracle is too clever.

### 2. Enforce Structural Asymmetry (Avoid Mirroring)
- The primary failure mode in differential testing is writing the same algorithm twice — two mirrored implementations share the same blind spots.
- Use a **fundamentally different internal representation** in the oracle than in production:
  - Production mutates state in place and maintains derived indexes/tables (`resources`, `properties`, `sync_changes`).
  - The oracle appends immutable events to an **append-only revision log** and derives views (such as `sync-collection` deltas or point-in-time snapshots) by folding over the log from first principles.
- The same principle generalizes across domains: test a B-tree/index against a sorted list, an incremental recurrence engine against brute-force day stepping, or a query optimizer against a naive full-table scan.

### 3. Keep the Oracle Purely Semantic; Adapt at the Wire Boundary
- Do **not** re-implement HTTP framing, XML codecs, SQL, or networking inside the oracle.
- Model clean semantic operations (`put`, `delete`, `proppatch`, `copy`, `move`, `sync_collection`, `multiget`) parameterized by `PolicyConfig`.
- Let a **zero-fixup wire adapter** translate each abstract step into real HTTP + XML requests against the production stack and compare raw observable outcomes. This tests every production layer end-to-end against a ~250-line semantic model.

### 4. Defend Against Shared Blind Spots
A reference oracle is only trustworthy if it is verified independently of production:
1. **Pin requirements to verbatim spec text:** Every normative rule in `invariants/` is line-pinned to `docs/rfcs/rfc*.txt` (`verify_citation`), and every ambiguity is surfaced explicitly in `oracle_policy.py`.
2. **Self-verify the oracle against declarative invariants:** Run the oracle itself through `INVARIANT_REGISTRY` across multiple `PolicyConfig` modes, plus randomized algebraic self-consistency checks (e.g., syncing from *any* historical token — unpaginated or paginated — must converge to the exact live state).
3. **Adversarially review the oracle before trusting it:** Audit the oracle as untrusted code (especially pagination, concurrent writes, preconditions, and rollback paths) before treating divergences as production bugs.

### 5. Keep Rules Clean-Room
- Never import `icaldav` production modules into `reference_oracle.py`, `schema.py`, `oracle_policy.py`, or `invariant_registry.py`.
- Never silently normalize broken wire output in test adapters; track confirmed production defects explicitly (e.g., `@pytest.mark.xfail(strict=True)` verified with `--runxfail`).
