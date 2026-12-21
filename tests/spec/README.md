# Clean-Room Specification & Differential Verification (`tests/spec/`)

This directory contains `icaldav`'s clean-room RFC verification harness:

- **`invariants/I-*.json`** — Machine-checkable protocol invariants grounded in verbatim, line-pinned quotes from `docs/rfcs/rfc*.txt`, each paired with positive and negative canary examples.
- **`oracle_policy.py`** — Explicit `StrEnum` policy modes (`PolicyConfig`) for RFC-allowed variations (`SHOULD`/`SHOULD NOT`/`MAY`) and RFC-silent/ambiguous choices.
- **`invariant_registry.py`** — Executable predicates evaluated against both synthetic canary examples and live wire traces.
- **`caldav_bridge.py`** — Zero-fixup live HTTP/XML bridge (`CalDavWireBridge`, `parse_multistatus_verbatim`) running against `CalDavRouter` on both `memory` and `sqlite` backends.
- **`reference_oracle.py`** — Pure-Python reference CalDAV/WebDAV state machine (`ReferenceCalDavOracle`) for stateful differential testing.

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
