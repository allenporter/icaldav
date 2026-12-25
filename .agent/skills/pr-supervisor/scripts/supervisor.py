#!/usr/bin/env python3
"""Helper CLI for the pr-supervisor meta-loop skill.

Subcommands:
  status                                        Show active pr-loop workers, PRs, CI, mergeability, and worktrees.
  dispatch <issue> <branch> <worktree> <title>  Create worktree from origin/main and start a worker.
  cleanup <conversation_id> <branch> <worktree> Remove worktree/branch and archive conversation.
  reconcile [--dry-run]                         Clean up worktrees/branches and archive all MERGED workers.
  rebase [--branch <name>]                      Auto-rebase clean behind/conflicting open PR worktrees onto origin/main.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import urllib.request
from pathlib import Path
from typing import Any


def _rpc(method: str, body: dict[str, Any]) -> dict[str, Any]:
    addr = os.environ["ANTIGRAVITY_LS_ADDRESS"]
    csrf = os.environ["ANTIGRAVITY_CSRF_TOKEN"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        f"http://{addr}/product.v1.ConversationService/{method}",
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Connect-Protocol-Version": "1",
            "x-antigravity-csrf-token": csrf,
        },
        method="POST",
    )
    with opener.open(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _last_transcript_line(conv_id: str) -> str:
    app_dir = Path.home() / ".gemini" / "antigravity"
    tpath = (
        app_dir / "brain" / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
    )
    if not tpath.exists():
        return ""
    lines = tpath.read_text(encoding="utf-8").splitlines()
    if not lines:
        return ""
    last = json.loads(lines[-1])
    content = (last.get("content") or "")[:200].replace("\n", " ")
    return f"step {last.get('step_index')} ({last.get('created_at')}): {content}"


def _issue_from_tags(tags: list[str]) -> str | None:
    for tag in tags:
        if tag.startswith("issue-"):
            return tag.removeprefix("issue-")
    return None


def _worktrees_by_branch() -> dict[str, str]:
    """Map local branch names to their active git worktree paths."""
    out = subprocess.check_output(["git", "worktree", "list", "--porcelain"], text=True)
    mapping: dict[str, str] = {}
    current_path = ""
    for line in out.splitlines():
        if line.startswith("worktree "):
            current_path = line.removeprefix("worktree ").strip()
        elif line.startswith("branch refs/heads/") and current_path:
            branch = line.removeprefix("branch refs/heads/").strip()
            mapping[branch] = current_path
        elif not line.strip():
            current_path = ""
    return mapping


def _list_active_workers() -> list[dict[str, Any]]:
    query: dict[str, Any] = {"tags": ["pr-loop"], "includeArchived": False}
    if project_id := os.environ.get("ANTIGRAVITY_PROJECT_ID"):
        query["projectId"] = project_id
    return _rpc("ListConversations", query).get("conversations", [])


def _load_prs_by_issue() -> dict[str, dict[str, Any]]:
    prs = json.loads(
        subprocess.check_output(
            [
                "gh",
                "pr",
                "list",
                "--state",
                "all",
                "--limit",
                "40",
                "--json",
                "number,title,state,headRefName,url,mergeable,mergeStateStatus,statusCheckRollup",
            ]
        )
    )
    pr_by_issue: dict[str, dict[str, Any]] = {}
    for pr in prs:
        branch = pr.get("headRefName", "")
        if "issue-" in branch:
            part = branch.split("issue-", 1)[1].split("-", 1)[0]
            if part.isdigit() and part not in pr_by_issue:
                pr_by_issue[part] = pr
    return pr_by_issue


def _classify_pr(pr: dict[str, Any], run_state: str) -> str:
    state = pr.get("state", "")
    if state == "MERGED":
        return "MERGED (run reconcile)"
    if state == "CLOSED":
        return "CLOSED"
    if pr.get("mergeable") == "CONFLICTING" or pr.get("mergeStateStatus") == "DIRTY":
        return "CONFLICTING (needs rebase)"
    checks = pr.get("statusCheckRollup") or []
    conclusions = [c.get("conclusion") or c.get("status") for c in checks]
    if any(c in ("FAILURE", "ERROR", "CANCELLED", "TIMED_OUT") for c in conclusions):
        return "CI_FAILED"
    if pr.get("mergeStateStatus") == "BEHIND":
        return "BEHIND (run rebase)"
    if (
        run_state == "RUN_STATE_IDLE"
        and checks
        and all(c == "SUCCESS" for c in conclusions)
    ):
        return "READY_FOR_REVIEW"
    return "OPEN"


def cmd_status(_args: argparse.Namespace) -> None:
    convs = _list_active_workers()
    pr_by_issue = _load_prs_by_issue()
    wt_by_branch = _worktrees_by_branch()

    print(f"Active pr-loop workers: {len(convs)}")
    for conv in convs:
        cid = conv["id"]
        title = conv.get("annotations", {}).get("title", "")
        state = conv.get("state", {})
        run_state = state.get("runState", "")
        tags = conv.get("metadata", {}).get("tags", [])
        issue = _issue_from_tags(tags) or "?"
        pr = pr_by_issue.get(issue)
        badge = _classify_pr(pr, run_state) if pr else run_state
        print(
            f"\n- #{issue} | {badge} | {run_state} | updated={state.get('updateTime')} | {cid}"
        )
        print(f"  title: {title}")
        if pr:
            checks = [
                f"{c.get('name')}={c.get('conclusion') or c.get('status')}"
                for c in (pr.get("statusCheckRollup") or [])
            ]
            branch = pr.get("headRefName", "")
            merge_info = f"{pr.get('mergeable', '?')}/{pr.get('mergeStateStatus', '?')}"
            print(
                f"  pr: #{pr['number']} ({pr['state']}, {merge_info}) {pr['url']} | checks: {', '.join(checks)}"
            )
            if wt := wt_by_branch.get(branch):
                print(f"  worktree: {wt} ({branch})")
        if run_state == "RUN_STATE_IDLE":
            summary = _last_transcript_line(cid)
            if summary:
                print(f"  last: {summary}")


def _build_worker_prompt(issue: int, worktree: str, branch: str) -> str:
    return f"""Resolve GitHub issue #{issue} using the `pr-loop` skill end-to-end.

## Workspace Isolation (CRITICAL)
A dedicated git worktree and branch have already been created for you from `origin/main`:
- **Worktree path**: `{worktree}`
- **Branch**: `{branch}`

Run ALL commands, file reads, and file edits exclusively inside `{worktree}`. Do NOT run `git checkout` or touch files in any other worktree. Skip Stage 0 branch creation since your branch is already checked out cleanly on `origin/main`.

## Goal & Completion Criteria
1. Read `{worktree}/.agent/skills/pr-loop/SKILL.md` and `gh issue view {issue}`.
2. Execute Stages 1 through 5 of `pr-loop` without skipping any gate. Do NOT pause for confirmation between Stage 4 and Stage 5 — once Stage 3 checks and Stage 4 review pass (9–10/10 with no `0`s), immediately commit, push, open the PR, and watch CI to green. Only pause in Stage 1 if requirements or design tradeoffs are genuinely ambiguous.
3. **Plain-English PR Description (REQUIRED)**: Lead with `Closes #{issue}`, explain in plain English what was broken/missing before ("Previously, ...") and what this change does behaviorally (avoid file-by-file symbol dumps), state clearly upfront if the PR is test-only, and summarize what tests cover and any deferred follow-ups.
4. After creating the PR, verify GitHub Actions CI passes (`gh pr checks --watch`). Fix any CI failures and re-verify until all checks are green.
5. End with a concise summary linking the PR URL, CI status, and any notes for the reviewer."""


def cmd_dispatch(args: argparse.Namespace) -> None:
    subprocess.check_call(["git", "fetch", "origin", "main"])
    subprocess.check_call(
        ["git", "worktree", "add", "-b", args.branch, args.worktree, "origin/main"]
    )
    subprocess.check_call(["./script/bootstrap"], cwd=args.worktree)
    res = _rpc(
        "CreateConversation",
        {
            "projectId": os.environ["ANTIGRAVITY_PROJECT_ID"],
            "title": f"#{args.issue}: {args.title}",
            "model": args.model,
            "tags": ["pr-loop", f"issue-{args.issue}"],
            "prompt": [
                {"text": _build_worker_prompt(args.issue, args.worktree, args.branch)}
            ],
        },
    )
    conv = res["conversation"]
    print(
        json.dumps(
            {
                "issue": args.issue,
                "id": conv["id"],
                "runState": conv["state"]["runState"],
            }
        )
    )


def _cleanup_worker(conv_id: str, branch: str, worktree: str | None) -> None:
    if worktree and Path(worktree).exists():
        subprocess.check_call(["git", "worktree", "remove", worktree])
    if branch:
        subprocess.run(["git", "branch", "-D", branch], check=False)
    _rpc(
        "UpdateConversation",
        {"conversationId": conv_id, "annotations": {"archived": True}},
    )


def cmd_cleanup(args: argparse.Namespace) -> None:
    _cleanup_worker(args.conversation_id, args.branch, args.worktree)
    print(
        json.dumps(
            {"archived": args.conversation_id, "removed_worktree": args.worktree}
        )
    )


def cmd_reconcile(args: argparse.Namespace) -> None:
    convs = _list_active_workers()
    pr_by_issue = _load_prs_by_issue()
    wt_by_branch = _worktrees_by_branch()
    reconciled: list[dict[str, Any]] = []

    for conv in convs:
        if conv.get("annotations", {}).get("pinned"):
            continue
        cid = conv["id"]
        issue = _issue_from_tags(conv.get("metadata", {}).get("tags", []))
        pr = pr_by_issue.get(issue or "")
        if not pr or pr.get("state") != "MERGED":
            continue
        branch = pr.get("headRefName", "")
        worktree = wt_by_branch.get(branch)
        entry = {
            "issue": issue,
            "pr": pr["number"],
            "conversation_id": cid,
            "branch": branch,
            "worktree": worktree,
        }
        if not args.dry_run:
            _cleanup_worker(cid, branch, worktree)
        reconciled.append(entry)

    if reconciled and not args.dry_run:
        subprocess.check_call(["git", "fetch", "origin", "main"])
    print(json.dumps({"dry_run": args.dry_run, "reconciled": reconciled}, indent=2))


def _try_rebase_worktree(worktree: str) -> str:
    dirty = subprocess.check_output(
        ["git", "-C", worktree, "status", "--porcelain"], text=True
    ).strip()
    if dirty:
        return "skipped_dirty_worktree"
    res = subprocess.run(
        ["git", "-C", worktree, "rebase", "origin/main"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        subprocess.run(["git", "-C", worktree, "rebase", "--abort"], check=False)
        return "needs_manual_conflict_resolution"
    subprocess.check_call(["git", "-C", worktree, "push", "--force-with-lease"])
    return "rebased_and_pushed"


def cmd_rebase(args: argparse.Namespace) -> None:
    subprocess.check_call(["git", "fetch", "origin", "main"])
    convs = _list_active_workers()
    pr_by_issue = _load_prs_by_issue()
    wt_by_branch = _worktrees_by_branch()
    results: list[dict[str, Any]] = []

    for conv in convs:
        issue = _issue_from_tags(conv.get("metadata", {}).get("tags", []))
        pr = pr_by_issue.get(issue or "")
        if not pr or pr.get("state") != "OPEN":
            continue
        branch = pr.get("headRefName", "")
        if args.branch and branch != args.branch:
            continue
        needs_rebase = pr.get("mergeable") == "CONFLICTING" or pr.get(
            "mergeStateStatus"
        ) in ("DIRTY", "BEHIND")
        if not args.branch and not needs_rebase:
            continue
        worktree = wt_by_branch.get(branch)
        status = _try_rebase_worktree(worktree) if worktree else "no_local_worktree"
        results.append(
            {
                "issue": issue,
                "pr": pr["number"],
                "conversation_id": conv["id"],
                "branch": branch,
                "worktree": worktree,
                "status": status,
            }
        )

    print(json.dumps({"results": results}, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="PR Supervisor Meta-Loop helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Show active pr-loop workers, PRs, and CI status")

    p_disp = sub.add_parser(
        "dispatch", help="Create worktree and spawn a pr-loop worker"
    )
    p_disp.add_argument("issue", type=int)
    p_disp.add_argument("branch")
    p_disp.add_argument("worktree")
    p_disp.add_argument("title")
    p_disp.add_argument("--model", default="pro")

    p_clean = sub.add_parser(
        "cleanup", help="Remove worktree/branch and archive conversation"
    )
    p_clean.add_argument("conversation_id")
    p_clean.add_argument("branch")
    p_clean.add_argument("worktree")

    p_rec = sub.add_parser(
        "reconcile", help="Clean up worktrees/branches and archive all MERGED workers"
    )
    p_rec.add_argument("--dry-run", action="store_true")

    p_reb = sub.add_parser(
        "rebase", help="Auto-rebase clean behind/conflicting open PR worktrees"
    )
    p_reb.add_argument("--branch", default=None)

    args = parser.parse_args()
    handlers = {
        "status": cmd_status,
        "dispatch": cmd_dispatch,
        "cleanup": cmd_cleanup,
        "reconcile": cmd_reconcile,
        "rebase": cmd_rebase,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    main()
