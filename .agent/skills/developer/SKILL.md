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
| `./script/lint` | Run formatting, linting, type checks, architecture, RFC coverage, and predicate quality (`--fix` auto-formats first). |
| `./script/check-architecture` | Verify layer isolation (0 handler XML / store aiohttp-XML violations). |
| `./script/check-rfc-coverage` | Verify groundtruth RFC requirement tracking in `docs/rfcs/status/*.yaml`. |
| `uv run python script/build_doc.py` | Build the `pdoc` documentation site (API reference + embedded Markdown guides) into `site/`. |
| `./script/update` | Sync dependencies when the repo is updated. |

## Standard Verification Flow

Run from the repository root before committing or opening a PR:

```bash
./script/lint && ./script/test -q
```

`./script/lint` runs `pre-commit run --all-files` (formatting, `ruff`, `ty`, `codespell`), `./script/check-architecture`, `./script/check-rfc-coverage`, and `./script/check-predicate-quality --ratchet`. For fast inner-loop iteration during development, pass specific test paths (e.g., `./script/test -q tests/path/to/test_foo.py`) before running the full gate.

## Notes
- All scripts prepend `$HOME/.local/bin` to `PATH`, set `UV_LINK_MODE=copy`, auto-sync `.venv` dev dependencies in fresh worktrees when using `uv`, and fall back to standard `python3`/`pip` tools if `uv` is absent.
- Use `git grep` instead of `rg` (ripgrep is not installed in the container), and use `./script/lint` / `./script/test` or `uv run ...` rather than bare `pre-commit`/`pytest`.
- Ruff enforces McCabe complexity `C901 <= 8` across both `icaldav/` and `tests/`; extract small helpers instead of suppressing with `# noqa`.
