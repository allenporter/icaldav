# Litmus Baseline Report

Baseline results for [`notroj/litmus`](https://github.com/notroj/litmus) WebDAV compliance tests run against a local `WebDavRouter` instance using [`script/check-litmus`](../script/check-litmus).

## Setup & Usage

- **Package**: `litmus 0.17` (installed via `apt-get install -y --no-install-recommends litmus` on GitHub Actions `ubuntu-latest`; older local distros such as Debian bookworm ship `litmus 0.13`, which triggers an explicit version-mismatch error against the CI baseline).
- **Server fixture**: Each of the five suites (`basic`, `copymove`, `props`, `locks`, `http`) runs against a fresh in-process `WebDavRouter` bound to `127.0.0.1` on an ephemeral port, using `MemoryWebDavStore()`, `MemoryPropertyStore()`, `MemoryLockStore()`, `MemorySyncStore()`, and `default_user="user"`.
- **Isolation**: `litmus` executes inside a temporary working directory per suite so its `debug.log` trace never pollutes the repository checkout.

```bash
# Run all 5 suites and enforce the recorded baseline (used by .github/workflows/litmus.yaml)
uv run ./script/check-litmus --check-baseline

# Run a single suite with full litmus output
uv run ./script/check-litmus --verbose locks

# Refresh tests/litmus_baseline.json after an intentional improvement
uv run ./script/check-litmus --update-baseline
```

The baseline check fails if the `litmus` version changes, any suite is missing, `passed` decreases, `failed` or `skipped` increases, a new failing test ID appears, or `warnings` increases while `passed` and `failed` are unchanged. Improvements pass and print a hint to ratchet `tests/litmus_baseline.json`.

## Baseline Results (`litmus 0.17`)

| Suite | Run | Passed | Failed | Skipped | Warnings |
| --- | ---: | ---: | ---: | ---: | ---: |
| `basic` | 16 | 16 | 0 | 0 | 0 |
| `copymove` | 13 | 13 | 0 | 0 | 0 |
| `props` | 33 | 33 | 0 | 0 | 0 |
| `locks` | 40 | 40 | 0 | 0 | 0 |
| `http` | 4 | 4 | 0 | 0 | 0 |
| **Total** | **106** | **106** | **0** | **0** | **0** |

## Historical Notes

Prior to #332, `script/check-litmus` targeted `CalDavRouter`, which intentionally rejects arbitrary non-calendar `PUT`s into ordinary collections and unmapped `LOCK`s (37/55 passing with 51 skipped and 4 warnings). Switching to `WebDavRouter` exercises the shared RFC 4918 handlers directly and reaches 100% pass (106/106, 0 skipped, 0 warnings) across all five suites.

Key fixes required to reach 100%:

- **Cross-kind `COPY`/`MOVE` overwrites** (`copymove`): allow overwriting a collection with a resource or vice versa when `Overwrite: T` (returning `204`), returning `412` for `Overwrite: F`, `403` for overwriting an ancestor collection, and `207` for locked descendants, while enforcing parent `Depth: 0` write locks and preserving direct destination locks per RFC 4918 §7.4/§7.6/§9.8.4/§9.9.3.
- **Null-namespace dead properties** (`props`): accept bare local property names (e.g. `<nonamespace xmlns="">`) in `PROPPATCH` and `PROPFIND` as `PropertyTag("", local)` — separate from `DAV:` — and serialize them without an invalid empty-namespace prefix.
- **Compact `MemoryWebDavStore` ETags** (`locks`): emit 128-bit (32-hex-char) SHA-256 ETags instead of 64-hex-char digests because `litmus`'s `complex_cond_put` / `fail_complex_cond_put` tests truncate formatted `If:` headers at 199 bytes when ETags exceed ~60 bytes.
