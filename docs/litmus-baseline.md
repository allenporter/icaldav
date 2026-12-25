# Litmus Baseline Report

Baseline results for [`notroj/litmus`](https://github.com/notroj/litmus) WebDAV compliance tests run against a local `CalDavRouter` instance using [`script/check-litmus`](../script/check-litmus).

## Setup & Usage

- **Package**: `litmus 0.17` (installed via `apt-get install -y --no-install-recommends litmus` on GitHub Actions `ubuntu-latest`; older local distros such as Debian bookworm ship `litmus 0.13`, which triggers an explicit version-mismatch error against the CI baseline).
- **Server fixture**: Each of the five suites (`basic`, `copymove`, `props`, `locks`, `http`) runs against a fresh in-process `CalDavRouter` bound to `127.0.0.1` on an ephemeral port, using `MemoryStore()` and `default_user="user"`.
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
| `basic` | 14 | 11 | 3 | 2 | 0 |
| `copymove` | 9 | 4 | 5 | 4 | 0 |
| `props` | 11 | 8 | 3 | 22 | 0 |
| `locks` | 17 | 10 | 7 | 23 | 4 |
| `http` | 4 | 4 | 0 | 0 | 0 |
| **Total** | **55** | **37** | **18** | **51** | **4** |

## Failure Classification

### 1. Intentional CalDAV-Only Resource Restrictions (and Cascading Effects)

`CalDavRouter` is a calendar-object server rather than a general-purpose WebDAV file store:

- **Non-calendar `PUT` into ordinary collections (`403 Forbidden`)**: `litmus` creates `/litmus/` with `MKCOL` (producing an ordinary collection) and uploads arbitrary non-iCalendar files, which `CalDavRouter` rejects. This directly accounts for:
  - `basic`: `2. put_get`, `3. put_get_utf8_segment`, `5. put_location` (skipping `6`–`7`).
  - `copymove`: `1. copy_init`, `7. copy_coll`, `9. move`, `10. move_coll` (skipping `2`–`5`), plus cascading `8. copy_shallow` (`405 Method Not Allowed`, body `Collection already exists`, because `7. copy_coll` failed before deleting `/litmus/ccsrc/`).
  - `props`: `4. propinit`, `27. propinit` (skipping `5`–`6`, `8`–`25`, `28`, and `30`; `7. propextended` passes), plus cascading `29. propmanyns` (`404 Not Found` because `/litmus/prop` was never created).
  - `locks`: `4. put`, `31. lock_collection`, cascading `32. owner_modify` (`403 Forbidden`), and the four warnings on `33. notowner_modify` (`MOVE`/`COPY`/`PROPPATCH` returned `404` and `PUT` returned `403` instead of `423` because `lockme.txt` was never created).
- **`LOCK` on unmapped URLs (`403 Forbidden`)**: `CalDavRouter` refuses to create lock-null/empty resources at unmapped URLs inside collections, accounting for `locks`: `5. lock_excl`, `22. lock_shared`, and `37. unmapped_lock` (and their skipped follow-on tests).

### 2. Confounded Lock Refresh Case (`locks` `35. indirect_refresh`)

- **`locks` `35. indirect_refresh` (`412 <DAV:lock-token-matches-request-uri/>`)**: Because `31. lock_collection` fails to `PUT /litmus/lockcoll/lockme.txt` (`403 Forbidden`), `/litmus/lockcoll/lockme.txt` does not exist when `35. indirect_refresh` runs. `icaldav/server/handlers/lock.py` returns `412 <DAV:lock-token-matches-request-uri/>` when the refresh target does not exist (`_target_exists`). Indirect refresh against **existing** resources within a `Depth: infinity` lock scope is already matched via `lock_covers_path`; whether refreshing a collection lock via an unmapped child URL should be supported is left as a separate follow-up outside this CI-only PR.
