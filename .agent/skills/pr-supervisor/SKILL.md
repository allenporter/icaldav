---
name: pr-supervisor
description: >-
  Orchestrate a concurrent backlog of GitHub issues by dispatching isolated
  git worktrees and pr-loop worker conversations via ConversationService,
  monitoring PR/CI lifecycle, cleaning up merged branches, and refilling slots.
  Use when the user asks to run multiple issues in parallel or manage a
  meta-loop of pr-loop conversations.
---

# PR Supervisor Meta-Loop

Coordinate `N` concurrent `pr-loop` worker conversations (default `2`–`4`) across disjoint GitHub issues.

Use the bundled helper script [supervisor.py](./scripts/supervisor.py) for deterministic status checks, worker dispatch, and cleanup:
- `python3 .agent/skills/pr-supervisor/scripts/supervisor.py status`
- `python3 .agent/skills/pr-supervisor/scripts/supervisor.py dispatch <issue> <branch> <worktree> "<title>"`
- `python3 .agent/skills/pr-supervisor/scripts/supervisor.py cleanup <conversation_id> <branch> <worktree>`

## 1. Survey Active State
1. Fetch latest `origin/main` (`git fetch origin main`).
2. List active worker conversations via `ConversationService/ListConversations` with `{"tags": ["pr-loop"], "includeArchived": false}`.
3. Check recent PRs (`gh pr list --state all --limit 20 --json number,title,state,headRefName,url,statusCheckRollup`).
4. Check open prioritized issues (`gh issue list --state open --label "priority: high" --limit 50 --json number,title,labels`), falling back to `priority: medium` when high-priority focused issues are exhausted.

## 2. Reconcile Merged Workers
For any worker whose PR is `MERGED`:
1. Remove its git worktree (`git worktree remove <path>`) and delete its local branch (`git branch -D <branch>`).
2. Archive its conversation via `ConversationService/UpdateConversation` (`{"annotations": {"archived": true}}`).
3. Refresh `git fetch origin main` before creating new worktrees.

## 3. Refill Open Slots (Up to Target Concurrency `N`)
Before dispatching issues belonging to a multi-phase architecture epic:
- Do not dispatch phases in parallel if they co-define shared API contracts or conventions (e.g., store streaming/range semantics and client streaming/range semantics) unless those contracts are already pinned in an approved design doc or parent issue.
- Require the first phase (or parent epic) to resolve cross-phase seams (storage cutover, transaction/atomicity boundaries, shared dependencies like principals) before fanning out implementation workers.

Skip any issue that already has an open PR or an active `issue-<N>` conversation. Prefer `scope: focused` issues touching disjoint areas of the codebase to avoid merge conflicts.

For each new slot:
1. Create a clean worktree from `origin/main`:
   `git worktree add -b fix/issue-<N>-<slug> <worktree-base>/issue-<N> origin/main`
2. Spawn a worker via `ConversationService/CreateConversation` with:
   - `projectId`: `$ANTIGRAVITY_PROJECT_ID`
   - `model`: `"pro"`
   - `title`: `#<N>: <short title>`
   - `tags`: `["pr-loop", "issue-<N>"]`
   - `prompt`: Instruct the worker to work exclusively inside `<worktree-base>/issue-<N>`, follow `.agent/skills/pr-loop/SKILL.md` Stages 1–5 (including a plain-English PR description), follow `.agent/skills/spec-verification/SKILL.md` for any RFC/protocol issue (removing `xfail`s, adding/extending clean-room `tests/spec/` invariants, grading Phase 1–3 against `rubric.md`, and promoting `docs/rfcs/status/rfc*.yaml` to `production_grade` when all `MUST`s pass), and verify CI is green via `gh pr checks --watch`.

## 4. Monitor & Flag Status
Use the `schedule` tool (e.g., `*/5 * * * *`) for periodic check-ins. Classify each worker:
- **Ready for Review**: `RUN_STATE_IDLE` + open PR + all CI checks green.
- **In Progress (Waiting on Subagent)**: `RUN_STATE_IDLE` + no PR yet, but the last transcript entry is waiting on a Stage 1 or Stage 4 `research` subagent — do **not** flag as stuck unless stalled.
- **Stuck / Needs Attention**: `RUN_STATE_IDLE` with no PR and no active subagent, or failing CI checks.
