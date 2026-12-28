# Contributing to `icaldav`

Thanks for contributing to `icaldav`. This page covers local setup, PR expectations, and where to find deeper contributor guides.

## Local Setup

Initialize or repair the `uv` environment and verify a clean baseline before editing code:

```bash
./script/bootstrap
./script/test && ./script/lint
```

## Making a Change

- Check recent commits on `main` and open pull requests before starting so you do not duplicate in-flight work.
- Keep each pull request focused on one cohesive problem and explain what changed and any practical trade-offs in plain English.
- Add focused tests covering the behavior you changed, and run `./script/test && ./script/lint` before opening a PR.
- When reporting a third-party server compatibility bug, include the server name/version and a minimal reproduction or sanitized request/response capture.

## Documentation & Specialized Guides

| Topic | Where to look |
| :--- | :--- |
| Module layers, storage contracts, and verification commands | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Engineering rules, RFC grounding, and test conventions | [AGENTS.md](AGENTS.md) |
| Clean-room RFC spec invariants and YAML status tracking | [tests/spec/README.md](tests/spec/README.md), [docs/rfcs/AGENTS.md](docs/rfcs/AGENTS.md) |
| Live Radicale/Baïkal interop and native-client wire fixtures | [tests/integration/README.md](tests/integration/README.md), [tests/interop/README.md](tests/interop/README.md) |
| User guides and API reference build | Run `uv run python script/build_doc.py` to verify `guides/` and `site/llms.txt` |

## Releases

Maintainers release new versions by bumping the version in `pyproject.toml` and publishing a GitHub Release (automated by `.github/workflows/publish.yaml`).
