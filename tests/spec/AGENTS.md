# Verification Harness & Compliance Bridge Rules

- **No fixups in test bridges:** Never repair, normalize away, or default broken wire output from `icaldav` (e.g., never add missing quotes around an `ETag`, strip trailing slashes from `href`s, coerce missing HTTP status lines, or map unknown XML tags via silent fallbacks). Emit raw wire outputs verbatim so invariants catch real bugs.
- **Keep error boundaries narrow:** Never swallow bare `Exception` or `ValueError` in bridges or scenario runners; unexpected crashes and malformed XML must fail loudly.
- **Avoid hidden defaults in test helpers:** Pass store backend (`"memory"` vs `"sqlite"`), headers, and preconditions explicitly rather than silently defaulting them.
- **Verify RFC citations line-pinned and byte-for-byte:** Every `SpecInvariant` citation must pin `line_start`/`line_end` (1-based) and matching `section` into `docs/rfcs/rfc*.txt`, verified automatically by `verify_citation()`.
- **Keep invariants clean-room:** Invariant statements and rationales must describe protocol behavior in RFC terms, never internal implementation symbols (`SQLiteStore`, `CoreWebDavEngine`, `CalDavRouter`, etc.).
- **Iterate one narrow RFC group at a time:** Ground each invariant group in verbatim RFC text, surface any RFC ambiguities in `oracle_policy.py` for an explicit policy decision, and ship positive + negative canary examples for every predicate.
- **Self-test new harnesses before trusting baselines:** Any new bridge or codec must ship with independent self-tests and negative canary tests proving deliberate wire defects are preserved verbatim and trip invariants.
- **Audit `xfail(strict=True)` with `--runxfail`:** Never trap passing controls or security/non-leak assertions inside `xfail` tests, and verify with `pytest --runxfail` that every `xfail` fails for the exact documented server defect rather than a test bug.
- **Keep reference oracles structurally asymmetric and clean-room:** Model the semantic state machine from first principles (e.g., append-only log + recomputation, zero `icaldav` imports, zero HTTP/XML/SQL) rather than mirroring production storage; see `tests/spec/README.md`.
