# Engineering & PR Hygiene

## 1. Keep Changes Focused on One Cohesive Problem
- Each PR or iteration should solve one logical problem and stand on its own.
- Avoid bundling unrelated prerequisites or drive-by refactors into the same change.
- Before starting or rebasing, check recent commits on `origin/main` and overlapping open PRs so you do not duplicate in-flight work or re-introduce superseded changes.
- For RFC invariants and spec compliance work, iterate **one narrow RFC section / requirement group at a time** rather than one-shotting multiple specs.
- Run the `code-review` skill (fresh-context adversarial review against RFCs, layer boundaries, edge cases, and tests) and fix blocking findings before opening or sending a PR.
- If PRs are stacked, retarget child PRs to `main` (`gh pr edit <n> --base main`) before merging and deleting the parent branch.

## 2. Ground Protocol Decisions in Verbatim RFC Text
- Mirrored RFC texts live in `docs/rfcs/rfc*.txt` and groundtruth requirement tracking lives in `docs/rfcs/status/*.yaml`.
- Always check the exact normative `MUST`/`SHOULD`/`MAY` wording in the mirrored RFC before encoding protocol behavior or invariants, track every normative `MUST` touched or discovered in `docs/rfcs/status/*.yaml` (verified via `./script/check-rfc-coverage --details`), and only mark a requirement `production_grade` once verified in code with zero `xfail` invariants.
- When an RFC permits multiple compliant behaviors (`SHOULD`/`MAY`) or is silent/ambiguous on a behavior choice, model it explicitly as a `StrEnum` policy mode in `tests/spec/oracle_policy.py` (using permissive names like `MAY_*` where the alternative is not required) rather than silently baking in an implicit assumption.
- **Assume `ical` is RFC 5545-conformant until proven otherwise**: CalDAV (RFC 4791) layers onto iCalendar (RFC 5545 + RFC 9073) and occasionally summarizes it loosely (e.g., RFC 4791 §7.10's `STATUS: x-name` row vs. RFC 5545 §3.8.1.11's closed `statvalue-event`). When `ical` rejects, drops, or evaluates a payload differently than expected, verify the payload against RFC 5545 and `ical`'s implementation/docs before adding a `ParsedComponent` workaround, an `xfail`, or an upstream issue. Separate three cases explicitly: (1) an RFC 5545-invalid test fixture or input (fix the fixture or reject it rather than hacking around it), (2) an intentional CalDAV-server vs. `ical`-library scope boundary (handle cleanly in `icaldav` without blaming `ical`), and (3) a verified RFC 5545 bug in `ical` (tag with `TODO(allenporter/ical#<n>)` only after verifying verbatim RFC 5545). Whenever a single-component engine helper runs alongside `ical`'s `Timeline`, verify parity between both paths so filter monotonicity holds.
- Define shared RFC/HTTP wire tokens (XML tags/attributes, precondition errors, HTTP methods/headers, `Depth`, `SyncLevel`, `LockScope`, `LockType`, `Overwrite`, media types, well-known paths, and iCalendar components/properties/parameters) as typed `StrEnum`s or constants with verified RFC section citations in `icaldav/webdav/protocol.py` (WebDAV/HTTP) or `icaldav/protocol.py` (CalDAV/iCalendar) rather than inline string literals, and narrow closed-set signatures to those `StrEnum`s so `ty` enforces them at type-check time.

## 3. Respect Layer Isolation
- Server handlers (`icaldav/server/handlers/`) MUST NOT import `xml.etree` directly; route XML parsing/serialization through `icaldav/xml/` and domain evaluation through `icaldav/engine/`.
- Storage implementations (`icaldav/store/`) MUST NOT import `aiohttp` or `xml.etree`.
- Keep `__init__.py` files minimal and use explicit `__all__` to separate public API from private helpers (which also controls `pdoc` API documentation visibility): keep `icaldav/__init__.py` minimal, keep layer packages (`client`, `server`, `store`) to a tight facade of primary entry points plus public submodules (never re-exporting full exception hierarchies or auth catalogs up into a parent layer, while omitting internal modules from `__all__`), and use cohesive leaf packages (e.g., `auth`, `exceptions`) to expose only their key public symbols.
- Use flat module names (no leading-underscore `_private.py` modules under `icaldav/`); control public visibility via `__all__` rather than `_`-prefixed filenames.
- Keep production modules under `icaldav/` and non-test support/schema modules under `tests/spec/` at or below 650 lines by extracting cohesive submodules rather than growing monoliths.
- Run `./script/check-architecture` and `./script/check-rfc-coverage` as part of verification.

## 4. Prefer Minimal, Idiomatic Changes
- Keep diffs tight and avoid reformatting unrelated docstrings or comments.
- **Fix flawed abstractions instead of layering workarounds**: pre-1.0, clean breaking API or schema redesigns are preferred over papering over shared-role hacks, sentinel fields, or callback inversion — surface the underlying flaw and propose the clean fix.
- **Require a concrete caller today**: before introducing a new store backend, base class, or compatibility re-export shim, name the real caller that needs it now (not a hypothetical future backend). When only one concrete caller exists, prefer plain, explicit code over speculative inheritance or shims.
- **Keep signatures, return types, and concurrency simple**:
  - Return a single cohesive type (raise a typed/HTTP exception on error paths rather than returning `Result | web.Response` unions).
  - Trust static types on internal/typed parameters rather than adding speculative `isinstance(..., bool)` runtime guards, and omit unnecessary default parameter values (especially on private helpers).
  - Prefer the simplest concurrency primitive (e.g., a single `asyncio.Lock` over multi-phase lock state machines) and reuse `aiohttp`, `ical`, and stdlib utilities instead of hand-rolling auth, HTTP, or recurrence helpers.
- Write docstrings in plain English describing the caller-facing contract rather than internal mechanics; put non-obvious *why* rationale in brief inline comments.
- Reuse existing public contracts and helpers rather than adding parallel hooks, defensive `getattr(...)` fallbacks, or unreachable branches.
- Fix underlying types or designs rather than adding `# type: ignore` or `# noqa` suppressions.
- Use `./script/bootstrap` to initialize or repair the development environment instead of ad-hoc `pip install` or virtualenv workarounds.
- Run `./script/test` and `./script/lint` (or `ruff`, `ty`, `check-architecture`, `check-rfc-coverage`) before finishing.

## 5. Write Focused, Self-Contained Tests
- Match tests to the module under test (e.g., `foo.py` -> `test_foo.py`).
- Keep each test focused on a single behavior; avoid `if/else` conditionals inside test bodies (split into separate focused tests instead), and use `@pytest.mark.parametrize` for input matrices.
- Keep test diffs proportional to the change: extend existing tests and reuse shared fixtures rather than duplicating setup boilerplate, avoid `_assert_*` helper wrappers, never use pytest `monkeypatch` (use stdlib `unittest.mock.patch` / `patch.object` / `patch.dict` instead, and avoid patching private helpers in fixtures), and avoid synthetic stub subclasses for contrived edge cases unless guarding a real failure mode.
- Never silently normalize away broken wire output in test helpers; assert exact protocol behavior so regressions fail loudly.

## 6. Communicate Tradeoffs in Plain English
- When presenting design options, tradeoffs, or PR descriptions, explain what changed and its practical implications in plain English rather than dense symbol lists.
