---
name: project_development
description: Use standardized scripts to manage the project environment, testing, linting, type checking, and architecture/RFC coverage verification.
---

# Project Development Skill

Standardized commands for developing and verifying `icaldav` using the `script/` toolchain.

## Core Scripts

| Script | When to use |
| :--- | :--- |
| `./script/bootstrap` | After cloning or when dependencies change. |
| `./script/setup` | When activating a virtual environment before development. |
| `./script/test` | Run pytest (`./script/test -q` for concise output). |
| `./script/lint` | Run formatting, linting, and type checks. |
| `./script/check-architecture` | Verify layer isolation (0 handler XML / store aiohttp-XML violations). |
| `./script/check-rfc-coverage` | Verify groundtruth RFC requirement tracking in `docs/rfcs/status/*.yaml`. |
| `./script/update` | Sync dependencies when the repo is updated. |

## Standard Verification Flow

Run from the repository root before committing or opening a PR:

```bash
./script/lint && ./script/test -q
```

`./script/lint` runs `pre-commit run --all-files` (formatting, `ruff`, `ty`), `./script/check-architecture`, and `./script/check-rfc-coverage`.

## Notes
- All scripts automatically use `uv` if installed, otherwise they fall back to standard `python3`/`pip` tools.
- If `script/bootstrap` fell back to user-level `pip` (no `uv` / no `.venv`) and `pytest`, `ruff`, or `ty` are not on `PATH`, prepend `export PATH="$HOME/.local/bin:$PATH"`. When invoking `ty check` directly outside a venv, pass `--extra-search-path "$(python3 -c 'import site; print(site.getusersitepackages())')"`.
- Ruff enforces McCabe complexity `C901 <= 8` across both `icaldav/` and `tests/`; extract small helpers instead of suppressing with `# noqa`.
