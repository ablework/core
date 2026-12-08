# GitButler (`but`) Workflow Rules

Use GitButler CLI (`but` 0.23+) as the primary version-control interface in every repository initialized with GitButler. For the full command, CLI-ID, and workflow reference, see [GitButler CLI Skill](git-butler-skill/SKILL.md).

## Required `but` Commands

Prefer `but` for all workspace, branching, committing, history editing, and remote synchronization tasks:

- Inspect state and diffs: `but status`, `but diff`, `but show <id>`
- Branch & stack management: `but branch`, `but apply`, `but unapply`, `but clean`
- Linked worktrees: `but worktree new <type>/<slug>`, `but worktree remove <name>`
- Committing & rewriting: `but commit -m "<msg>"`, `but amend`, `but absorb`, `but squash`, `but split`, `but move`, `but reword`, `but uncommit`
- Recovery: `but oplog`, `but undo`, `but redo`
- Remote & PR operations: `but pull`, `but push`, `but pr`
- Machine-readable output for agents: pass `--json` (and `--status-after` on mutations when subsequent steps need updated CLI IDs; see `but help cli-ids`).

## Banned `git` Write Commands

Do **not** use raw `git` commands that mutate branches, index, commits, or remotes inside a GitButler-managed workspace:

- `git add`
- `git commit`
- `git checkout`
- `git switch`
- `git restore`
- `git branch` (creating, deleting, or renaming branches)
- `git merge`
- `git rebase`
- `git reset`
- `git clean`
- `git revert`
- `git stash`
- `git cherry-pick`
- `git fetch`
- `git push`
- `git pull`
- `git worktree` (mutating: `add`, `remove`, `prune`, `move`, `lock`, `unlock`, `repair`; read-only `git worktree list` is allowed)

`but` 0.23+ works directly in existing Git repositories without a separate setup command. If the target branch is missing, configure it with `but config target origin/main`.

## Bootstrap Exception (Empty Remote)

`but push` inherits its push remote from the configured Target Branch (for example `origin/main`, inspectable via `but config target` and `but config push-remote`).

On a brand-new repository whose remote has no `main` branch yet, `but push` cannot resolve a target/push remote until the initial branch exists upstream:

1. Perform the one-time initial push (`gh repo create ... --push` or `git push -u origin main`) so `origin/main` exists.
2. From that point onward, use `but` exclusively (`but branch`, `but commit`, `but push`, `but pr`, `but merge`) for all mutations.

## Branch Naming Convention

Name virtual and stacked branches using `<type>/<short-slug>` in lowercase kebab-case matching Conventional Commit types:

### Good Branch Names

- `feat/oxlint-config`
- `fix/commit-msg-wrap`
- `docs/security-policy`
- `refactor/sync-engine`
- `ci/pin-action-shas`
- `chore/update-bun`

### Bad Branch Names

- `new-feature` (missing `<type>/` prefix)
- `Feature/Oxlint` (uppercase characters)
- `wip` (non-descriptive, missing prefix)
- `fix_bug_123` (underscores instead of `<type>/<slug>`)

## Workflow Examples

Fast-path selective commit onto a new branch:

```sh
but diff
but commit -b feat/oxlint-config -m "feat(ts): add oxlint template" uvw:2e4
```

Stacked PR workflow with auto-merge and post-merge sync:

```sh
but branch new feat/base-types
but commit -m "feat(cli): extract linter option type"
but pr new
but pr auto-merge
# After PR merges on GitHub:
but pull
```

## GitHub Forge Integration (`but pr`)

1. Authenticate once with `but config forge auth`.
2. Configure `.github/PULL_REQUEST_TEMPLATE.md` via `but pr template`.
3. Open PRs (including stacked PRs) with `but pr new` or `but pr -d` (draft).
4. Toggle draft state and auto-merge from the terminal via `but pr set-ready`, `but pr set-draft`, and `but pr auto-merge`.
5. Reconcile merged PRs and update remaining stacked branches with `but pull`.

## PR Stacks (Stacked Branches)

Use stacked branches when a single PR would exceed ~400–500 LOC, spans distinct architectural layers (for example schema -> core logic -> CLI), or depends on an unmerged prerequisite fix:

1. **Create stacked branches**: Build from the bottom branch up using `but branch new <type>/<parent>` followed by `but branch new -A <type>/<parent> <type>/<child>`, and open PRs with `but pr new`.
2. **Keep unrelated work parallel**: Independent changes belong in separate unstacked lanes targeting `main`, not in a stack.
3. **Merge strictly bottom-up**: `reusable-pr-labeler.yml` applies the `stack` label while a PR targets a non-default parent branch, and `reusable-stack-guard.yml` blocks merging until that parent PR lands in `main`.
4. **Reconcile after each merge**: Once the bottom PR squash-merges into `main`, GitHub automatically retargets the next PR to `main`, removes the `stack` label, and unblocks `stack-guard`. Run `but pull && but push` locally so stacked commits stay cleanly rebased.

## Linked Worktrees (`but worktree`)

Use virtual branches (`but branch new`) by default for parallel edits in a single checkout sharing `node_modules` or build caches. Reach for linked worktrees (`but worktree new <type>/<slug>`) when tasks need isolated filesystems:

- **Parallel AI agents editing simultaneously**: Each agent runs tests and edits files in its own checkout without clobbering uncommitted changes or lockfiles, while `but status` tracks every worktree as a lane and `but pull` rebases them together.
- **Heavy builds or conflicting servers**: Keep a long build or dev server running in one checkout while testing another branch cleanly.
- **Clean PR reviews**: Run `but worktree new review/pr-42 -A origin/<branch>` to inspect and run tests on another branch without disturbing your workspace.
- **Disposable spikes**: Clean up failed experiments cleanly via `but worktree remove -f <name> && but branch delete <name>`.

Worktree rules:

1. Create and remove linked worktrees exclusively with `but worktree new <type>/<slug>` and `but worktree remove <name>` (never mutating `git worktree` subcommands).
2. Inside a linked worktree, omit `-b` on `but commit -m "<msg>"` so commits land on that worktree's checked-out branch.
3. `core.hooksPath` is shared via `.git/config`, but untracked dependencies (such as `node_modules/`) require `bun install` in a fresh worktree.
4. Keep any third-party worktrees outside the repository root or excluded via `.git/info/exclude` so bare `but commit` calls in the main checkout do not stage them.

## Banned Hook-Bypass Flags

Never bypass `pre-commit` or `commit-msg` hooks:

- Never pass `--no-hooks` or `--no-verify` to `but commit` or `git commit`.

## Allowed Read-Only `git` Commands

Read-only `git` inspection commands are permitted when `but` does not provide the needed view:

- `git log`
- `git blame`
- `git show`
- `git rev-parse`
- `git config --get`
