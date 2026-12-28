# Contributing to `icaldav`

End-to-end workflows for human contributors, maintainers, and AI agents working in the `icaldav` repository. For mandatory engineering hygiene and PR rules, read [AGENTS.md](AGENTS.md). For the layer DAG, storage schemas, and full verification command table, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Environment Onboarding

Initialize or repair the `uv` environment and confirm a clean baseline before editing code:

```bash
./script/bootstrap
./script/test && ./script/lint
```

Check recent commits on `origin/main`, open PRs, and live RFC status (`./script/check-rfc-coverage --details`) so you do not duplicate in-flight work.

## Implementing Features and Fixes

1. Choose the right layer following the acyclic DAG in [ARCHITECTURE.md](ARCHITECTURE.md): generic WebDAV belongs in `icaldav.webdav.*` (zero `ical` imports); CalDAV specialization belongs in `icaldav.*`.
2. Define shared RFC/HTTP wire tokens as typed `StrEnum`s or constants in `icaldav/webdav/protocol.py` or `icaldav/protocol.py` rather than inline string literals.
3. Put pure domain logic in `engine/` (unit-tested in `tests/engine/` with zero HTTP or XML), wire codecs in `xml/`, and thin request adapters in `server/` raising `DavHttpError`.
4. Add focused tests matching the module under test (using `unittest.mock.patch` rather than pytest `monkeypatch`, with no `# type: ignore` or `# noqa` suppressions).
5. Run `./script/test && ./script/lint` before opening a PR.

## Advancing RFC Requirements (`prototype` -> `production_grade`)

1. Verify verbatim `MUST`/`SHOULD`/`MAY` wording in `docs/rfcs/rfc*.txt`, and verify RFC 5545 payloads against `ical` before attributing a bug.
2. Model RFC-permitted choices (`SHOULD`/`MAY`) as `StrEnum` modes in `tests/spec/oracle_policy.py`.
3. Add clean-room invariants (`tests/spec/invariants/I-*.json`) and predicates (`tests/spec/predicates/`) with zero `icaldav` imports, then run:
   ```bash
   ./script/test tests/spec/harness/test_invariants.py
   ./script/check-predicate-quality --ratchet
   ```
4. Wire live compliance tests (`@pytest.mark.spec_invariant(...)`) and differential/PBT coverage, burn down `xfail` defects, update `docs/rfcs/status/rfc*.yaml`, and verify with `./script/check-compliance`.

See [tests/spec/README.md](tests/spec/README.md) and [docs/rfcs/AGENTS.md](docs/rfcs/AGENTS.md) for the full three-seam verification model and YAML tracking rules.

## External Compliance Suites and Live Interop

Validate server and client changes against third-party test suites and real servers:

```bash
./script/check-litmus --check-baseline
./script/check-caldavtester --check-baseline
./script/check-caldav-server-tester --check-baseline
./script/check-live-server
```

When you fix a recorded failure, tighten the corresponding baseline file (`docs/litmus-baseline.md`, `docs/caldavtester-baseline.md`, or `docs/caldav-server-tester-baseline.md`). See [tests/integration/README.md](tests/integration/README.md) and [tests/interop/README.md](tests/interop/README.md) for Radicale, Baïkal, and curated native-client wire fixtures.

## Review and PR Hygiene

- Keep each PR scoped to one cohesive problem and explain practical tradeoffs in plain English.
- Run fresh-context adversarial review against RFCs, layer boundaries, security/concurrency, docstring contracts, and test proportionality before merging.
- For stacked PRs, retarget child PRs to `main` (`gh pr edit <n> --base main`) before merging and deleting parent branches.

## Documentation and Releases

- Keep user guides under `guides/` aligned with runnable code and relative `.md` links, then verify the `pdoc` site and `site/llms.txt` build cleanly:
  ```bash
  uv run python script/build_doc.py
  ```
- Releases bump the version in `pyproject.toml` and publish via GitHub Releases (`.github/workflows/publish.yaml`).
