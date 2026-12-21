# Engineering & PR Hygiene

## 1. Keep Changes Focused on One Cohesive Problem
- Each PR or iteration should solve one logical problem and stand on its own.
- Avoid bundling unrelated prerequisites or drive-by refactors into the same change.
- For RFC invariants and spec compliance work, iterate **one narrow RFC section / requirement group at a time** rather than one-shotting multiple specs.
- Run a hostile adversarial review (subagent auditing the diff against RFCs, edge cases, and tests) and fix blocking findings before opening or sending a PR.
- If PRs are stacked, retarget child PRs to `main` (`gh pr edit <n> --base main`) before merging and deleting the parent branch.

## 2. Ground Protocol Decisions in Verbatim RFC Text
- Mirrored RFC texts live in `docs/rfcs/rfc*.txt` and groundtruth requirement tracking lives in `docs/rfcs/status/*.yaml`.
- Always check the exact normative `MUST`/`SHOULD`/`MAY` wording in the mirrored RFC before encoding protocol behavior or invariants.
- When an RFC permits multiple compliant behaviors (`SHOULD`/`MAY`) or is silent/ambiguous on a behavior choice, model it explicitly as a `StrEnum` policy mode in `tests/spec/oracle_policy.py` (using permissive names like `MAY_*` where the alternative is not required) rather than silently baking in an implicit assumption.

## 3. Respect Layer Isolation
- Server handlers (`icaldav/server/handlers/`) MUST NOT import `xml.etree` directly; route XML parsing/serialization through `icaldav/xml/` and domain evaluation through `icaldav/engine/`.
- Storage implementations (`icaldav/store/`) MUST NOT import `aiohttp` or `xml.etree`.
- Keep `icaldav/__init__.py` minimal — prefer canonical submodule imports over top-level re-export sprawl.
- Run `./script/check-architecture` and `./script/check-rfc-coverage` as part of verification.

## 4. Prefer Minimal, Idiomatic Changes
- Keep diffs tight and avoid reformatting unrelated docstrings or comments.
- Fix underlying types or designs rather than adding `# type: ignore` or `# noqa` suppressions.
- Run `./script/test` and `./script/lint` (or `ruff`, `ty`, `check-architecture`, `check-rfc-coverage`) before finishing.

## 5. Write Focused, Self-Contained Tests
- Match tests to the module under test (e.g., `foo.py` -> `test_foo.py`).
- Keep each test focused on a single behavior; use `@pytest.mark.parametrize` for input matrices.
- Never silently normalize away broken wire output in test helpers; assert exact protocol behavior so regressions fail loudly.
