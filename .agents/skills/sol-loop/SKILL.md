---
name: sol-loop
description: Review a change with one independent reviewer when the user asks for a sol loop or full-send calls for it.
---

# sol-loop

Have a second model review your code in a loop before (or after) opening a PR.

Make the smallest possible changes to satisfy the reviewer. Push back on scope
creep. If the PR size starts to grow meaningfully from review changes, stop
immediately.

## Reviewer

Use GPT-6.3 Astra (`gpt-6.3-astra`) at `medium` reasoning effort for each
review round unless the user specifies another model or effort. Keep the
same reviewer across rounds when the harness supports it.

Use one reviewer at a time. The reviewer must not start subagents.

## Budget

- Up to 3 rounds (up to 5 for security, auth, permissions, data loss, or
  concurrency, or if the user asks).
- Stop early if a round only has nits, or if your edits are only docs,
  comments, formatting, or deleting redundant tests.
- Keep a ledger of finding IDs, severity, outcomes and reported usage.

## 1. Scope

Check `git status --short` and keep unrelated changes out of scope (stop and
ask if they overlap). Find the base commit (`git merge-base HEAD
origin/<base-branch>` after `git fetch origin`, or `HEAD` for uncommitted work
only). Run the relevant checks before sending for review.

## 2. Start the reviewer

Check the harness for the selected model and effort. Use their exact values
when delegating. If the user specified either setting and a route cannot
honor it, skip that route. Report a blocker if no route can honor the
request. Never attribute an unverified review to the selected model.

In T3, call `orchestrator_capabilities`. Use `delegate_task` every round
(`role: "review"`, `mode: "async"`). Save `taskId`. Use a new
`clientRequestId` per round. `childThreadId` is for storage. Do not use
`t3_thread_send`, `create_threads`, or `t3_thread_launch` for review.

If T3 tools are not listed, try one direct capability call. Outside T3,
use a native subagent and save its ID. In Codex, check `list_agent_models`
and set both `model` and `reasoning_effort` on `spawn_agent` with
`fork_turns: "none"`. Send the full brief below. In Claude Code, use a
custom subagent only if it supports the selected model and effort.

If direct delegation is unavailable, try these fallbacks in order.

Fallback 1 (local Codex CLI). If `codex` is installed and authenticated
locally, pipe the round brief to a read-only non-interactive review. Use
the selected model and effort in place of the defaults below when overridden.

`codex exec -s read-only -m gpt-6.3-astra -c model_reasoning_effort="medium" -`

Record the model and effort reported by `codex`. Local `codex exec` reviews
the working tree directly, so do not commit or push during the loop. If the
CLI is unavailable or fails, use Fallback 2 only when the user has left
model and effort selection to the skill.

Fallback 2 (`@codex review` on GitHub via `chatgpt-codex-connector`):

- Commit the scoped changes (keep unrelated working-tree changes out) and push
  the branch. This fallback is the one exception to "Do not push during the
  loop" in section 5.
- Check for an existing PR on the branch (`gh pr view --json number,url,headRefOid,isDraft`).
  If no PR exists yet, open a draft PR (`gh pr create --draft`) so `file-pr`
  (or the user) can finalize the description and mark it ready later.
- Check whether `chatgpt-codex-connector` already completed or is actively
  reviewing the pushed `HEAD` SHA (`codex-review-state:v1` /
  `codex-review-receipt:v1`). If not, post `@codex review` verbatim with
  `gh pr comment <n> --body "@codex review"`. Do not add the
  `leaving-pr-comments` banner to this trigger comment.
- Wait only for Codex to finish on `HEAD` (not full CI): run `babysit-pr`'s
  `scripts/pr-wait <n> --until reviewed --timeout 600` (using its absolute
  path), or in T3 Code use `watch_pull_request` and verify
  `chatgpt-codex-connector` completed on `HEAD` (call `unwatch_pull_request`
  before stopping).
- If `chatgpt-codex-connector` times out, errors, or is unavailable on the
  repo, report the blocker. Do not substitute another model and never treat
  timeout or silence as approval.

Do not edit scoped files while review runs. Wait for the notice. Do not
poll or start a second reviewer. Timeout, error, or no reply is not
approval. On failure, cancel, verify stop, restart with the ledger.

Send this brief in round 1:

```
Review only. Do not edit, commit, push, comment on PRs, or start subagents.
Repo: <abs path>
Base: <sha> (diff with `git diff <base> [-- <paths>]`, plus untracked files in `git status --short`)
Intent: <1-2 sentences>
Out of scope: <scope>
Checks: <results; note missing or pre-failing>

Read surrounding code. Find real bugs, broken callers, or mismatches with intent.
Skip style unless it hides a bug. Favor the smallest change.
Flag unneeded code, guards, or low-value tests (say whether to delete, trim, or fold).
Do not ask for tests on rare edge cases, UI polish, or nits. Only ask for a test if you name the realistic regression and why existing checks miss it.

Severity: blocker (intent is broken), should (real bug callers will hit), nit (everything else).
Reply format:
VERDICT: APPROVE or CHANGES
S1 [blocker|should|nit] <file>:<line> <issue>. Fix: <suggestion>
```

## 3. Handle findings

Verify each finding and its severity yourself. Rare edge cases, other paths,
or bare "add a test" asks are nits no matter how they are labeled.

- **Agree:** Make the smallest fix (prefer deleting or narrowing code over
  adding helpers, caches, or options) and prove it works. Keep a permanent test
  only if it clears the repo's testing bar.
- **Disagree:** Reply with concrete evidence (`file:line`, test, or output).
- **Nit or out of scope:** Decline in one line and note it as a follow-up.

Re-run checks and `git diff --shortstat <base>`. If the PR grew meaningfully
from review changes, stop immediately and check with the user before doing more.

In the `@codex review` PR fallback, treat Codex's inline review threads on
`HEAD` as findings and a completed review with no unresolved findings (or a
receipt reporting no major issues) as `APPROVE`. For each handled inline
thread, reply with the fix or written reason using `leaving-pr-comments`, then
resolve the thread after the reply posts.

## 4. Follow-up rounds

Run another round only if a blocker or `should` is still open, or if behavior
code changed after the last review.

Send a fresh review task (or follow up the saved subagent) with the original
brief, what you fixed or disputed (with evidence), and the diff since the last
round. Ask the reviewer to check only open findings and changed code, and mark
each old ID as `resolved` or `still open: <reason>`.

In the `@codex review` PR fallback, commit the fixes, push the branch, post
`@codex review` verbatim as a top-level PR comment, and wait for Codex on the
new `HEAD` with `pr-wait <n> --until reviewed --timeout 600` (same 3-round
default / 5-round extended budget).

## 5. Finish

- **Approved:** No open blockers or `should` items on the current diff.
- **Stuck or out of rounds:** Summarize both sides in 2-3 lines each and let
  the user decide. Hitting the round limit is not approval.

Only the GitHub review fallback may push during the loop. Otherwise push after
approval only if asked. When pushing to
a PR, add above the model blurb:

`Reviewed with sol-loop: <N> rounds with <model display name>. Verdict: approved.`

For GitHub reviews, use `@codex review` as the model name. Include effort only
when verified. Report the rounds, model, diff size before and after review,
fixes, declined findings, usage if reported, and whether you pushed.
