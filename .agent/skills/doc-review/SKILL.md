---
name: doc-review
description: Step-by-step workflow for grading, auditing, and reviewing documentation PRs against icaldav's altitude model, 5-point rubric, code parity checks, and 4-persona cold-read tests.
---

# Documentation Review Skill

Use this workflow to audit existing docs or review a documentation PR in `icaldav`. Always read `.agent/rules/documentation-style.md` first so you grade against the current altitude model and rubric.

## Step 1: Map Scope, Assign Altitude, and Flag Violations

1. List every documentation file in scope (e.g., `git diff --name-only origin/main...HEAD` or the requested doc set).
2. Assign each file its tier from `.agent/rules/documentation-style.md`:
   - **30,000 ft — Orientation**: `README.md` (~150–190 lines), `llms.txt`
   - **10,000 ft — Library How-To Guides**: `guides/*.md` under **Using `icaldav`** in `guides/index.md`
   - **Deep Dives — Technical Articles**: `guides/*.md` under **Technical Articles** in `guides/index.md`
   - **1,000 ft — API Reference**: `pdoc` docstrings across `icaldav/`
   - **Ground Level — Architecture & Contributor**: `ARCHITECTURE.md`, `AGENTS.md`, `docs/*.md`, `tests/spec/AGENTS.md`, `tests/spec/README.md`
3. Check for altitude violations:
   - Lower-altitude internals, raw compliance dumps, or duplicated guides leaking upward (especially into `README.md` or How-To guides).
   - Missing up/down links (e.g., Technical Articles not linking up to How-Tos for quick usage or down to `ARCHITECTURE.md` for architecture maps).
   - Line-budget bloat in `README.md` (target ~150–190 lines).
4. Flag AI writing tells and style issues:
   - SaaS and AI excess vocabulary (*"robust"*, *"seamlessly"*, *"effortlessly"*, *"delve"*, *"leverage"*, *"streamline"*, *"empower"*, *"cutting-edge"*, *"landscape"*, *"tapestry"*, *"just work"*, *"complete, modern solution"*, *"Performance Heroics"*).
   - Formulaic AI structures: negative parallelisms (*"not just X, but Y"*), compulsive triplets, throat-clearing or slide-deck intros (*"Here is an overview of..."*), wrap-up filler (*"Overall,"*, *"In conclusion,"*, *"Key takeaways:"*), inflated significance, and empty interpretive tack-ons.
   - Formatting noise: bold-prefix prose bullet lists (`- **Catchy Label**: ...`) or deeply nested bullet soup where prose, numbered steps, or a table fits better; decorative emojis in headings/bullets; ASCII banners; unverified badges; or boilerplate sections/directory trees that add filler.
   - Heavy em-dash density, uniform robotic sentence cadence, or refactor-history narration ("previously...", "after the refactor...").
   - Passive voice, evasive hedging (*"typically"*, *"generally"*), unanchored metrics/percentages not backed by code or benchmarks, or vague caveats that hide exact behavior, defaults, or protocol limits.
   - In docstrings and comments: restating obvious syntax (*what* instead of *why*) or boilerplate `Args:`/`Returns:` blocks on self-evident helpers.

## Step 2: Verify Code Parity & Build Health

Cross-check every technical claim against the live codebase instead of trusting prior docs:

1. **Canonical submodule imports (`icaldav/`)**: Verify every import path in examples resolves cleanly (remember `icaldav/__init__.py` is intentionally minimal; callers import from `icaldav.client.*`, `icaldav.server.*`, `icaldav.store.*`, `icaldav.webdav.*`, `icaldav.cli`).
2. **Dependencies & CLI (`pyproject.toml`, `icaldav/cli/`)**:
   - Confirm runtime dependency and Python version claims match `pyproject.toml` (`aiohttp`, `aiosqlite`, `ical`, `>=3.12`).
   - Confirm CLI commands and flags match `icaldav/cli/`.
3. **Sync, server, store, and RFC compliance mechanics**:
   - Spot-check documented behavior against `icaldav/client/sync.py`, `icaldav/client/discovery.py`, `icaldav/server/router.py`, `icaldav/store/sqlite.py`, `icaldav/store/cache.py`, and `docs/rfcs/status/*.yaml`.
   - Ensure server framework claims match reality (`aiohttp` router, not unimplemented ASGI/FastAPI adapters).
4. **Links, snippets, and site build**:
   - Confirm cross-guide links use relative `.md` paths (valid on both GitHub and `pdoc`) and contain zero `file://` URIs.
   - Run `uv run python script/build_doc.py` (or `python3 script/build_doc.py`) and verify it completes with no errors and leaves no temporary files in `icaldav/`.
   - Run key Python code snippets from `README.md` and modified guides against the local package to confirm they execute without error.
   - Run `./script/lint` to verify formatting, `ruff`, `ty`, `codespell`, `check-architecture`, `check-rfc-coverage`, and `check-predicate-quality` pass.

## Step 3: Run the 4-Persona Cold-Read Test

Invoke a fresh-context `research` subagent (so it has no prior bias from authoring the docs) and ask it to evaluate the docs in scope from four distinct reader perspectives:

1. **Quick-Start Sync Consumer**: Wants to install `icaldav`, authenticate to a CalDAV server, sync a calendar to local SQLite cache (`SQLiteSyncCache`), and query events with `ical`'s timeline in under 60 seconds.
2. **Embeddable Server Developer**: Wants to mount `CalDavRouter` (or `create_app`) in an `aiohttp` application backed by `SQLiteStore`, configure authentication/principals/ACLs, and serve native CalDAV clients (iOS, macOS, Thunderbird, DAVx⁵).
3. **Real-World Server Integrator**: Connecting to a third-party CalDAV server (iCloud, Radicale, Baïkal, Nextcloud, Fastmail) and needs to understand autodiscovery, auth options, RFC 6578 `sync-collection` vs. ETag fallback, and server compatibility quirks.
4. **Contributor / Spec Verifier**: Wants to bootstrap a local dev environment (`./script/bootstrap`), understand the `server -> xml -> engine -> store` layer architecture, run `./script/test`, `./script/lint`, `script/build_doc.py`, and run the RFC compliance / spec verification suites.

For each persona, record:
- First file they land on and how many hops it takes to reach an answer.
- Whether the code snippet or command is complete and unambiguous.
- Any missing link, dead end, or jargon wall.

## Step 4: Score Against the 5-Point Rubric & Produce Report

Score each dimension from 0 to 2 (10 points total). **Ship bar: 9–10 with no `0`s.**

Use this report template in your review summary:

```markdown
# Documentation Review Report

**Scope**: <files reviewed>
**Overall Score**: <X>/10 — <SHIP | REVISE>

## Rubric Breakdown

| Dimension | Score | Notes |
| :--- | :---: | :--- |
| 1. Altitude Fit | /2 | |
| 2. Time-to-First-Answer | /2 | |
| 3. Optionality & Honest Tradeoffs | /2 | |
| 4. Single Source of Truth | /2 | |
| 5. Code & Build Accuracy | /2 | |

## Code Parity & Build Checks
- Submodule imports & `pyproject.toml` parity: <PASS/FAIL + notes>
- Client sync / server / store / RFC accuracy: <PASS/FAIL + notes>
- Relative `.md` links & zero `file://` URIs: <PASS/FAIL + notes>
- `script/build_doc.py`: <PASS/FAIL>
- Snippet execution: <PASS/FAIL>
- `./script/lint`: <PASS/FAIL>

## 4-Persona Cold-Read Summary
- **Quick-Start Sync Consumer**: <hops, gaps>
- **Embeddable Server Developer**: <hops, gaps>
- **Real-World Server Integrator**: <hops, gaps>
- **Contributor / Spec Verifier**: <hops, gaps>

## Required Changes (Blockers)
1. ...

## Optional Suggestions
1. ...
```
