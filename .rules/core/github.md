# GitHub Repository Governance Rules

All repositories maintained under `drktgh` standardize on consistent community files, repository settings, rulesets, releases, and security controls—provisioned declaratively via `rules github apply`.

## Standardized Markdown & `.github/` Files

Core sync includes the following managed community health and automation files:

- `CONTRIBUTING.md` — Workflow, `but`-first guidelines, and verification steps.
- `SECURITY.md` — Vulnerability reporting policy and response timelines.
- `CODE_OF_CONDUCT.md` — Contributor Covenant standard.
- `.github/PULL_REQUEST_TEMPLATE.md` — Standardized PR summary, testing, and checklist (compatible with `but pr template`).
- `.github/ISSUE_TEMPLATE/{bug_report.yml,feature_request.yml,task.yml,config.yml}` — Structured GitHub Issue forms with native Issue Types (`Bug`, `Feature`, `Task`).
- `.github/CODEOWNERS` — Default code ownership (`* @drktgh`).
- `.github/release.yml` — Categorized GitHub Release note sections.
- `.github/SUPPORT.md` — Support channels and issue-filing guidance.
- `.github/dependabot.yml` — Automated weekly dependency PRs (`github-actions` plus active language ecosystems, `chore(deps)` prefix).

Starter templates (copied on `init --templates` without overwriting existing files):

- `README.md` (`README.template.md`)
- `CHANGELOG.md` (Keep a Changelog starter)
- `.github/FUNDING.yml`
- `release-please-config.json` and `.release-please-manifest.json`

## Repository & Merge Settings

- **Squash-only merges**: Enable squash merges (`PR_TITLE` + `COMMIT_MESSAGES`); disable merge commits and rebase merges to maintain a clean linear history on `main`.
- **Auto-delete head branches**: Enable `delete_branch_on_merge`.
- **Auto-merge**: Enable `allow_auto_merge` so `but pr auto-merge` works out of the box.
- **Disable unused tabs**: Disable Wiki (`has_wiki: false`) unless explicitly needed.

## Branch & Tag Rulesets

1. **`protect-main` (Branch Ruleset on `~DEFAULT_BRANCH`)**:
   - Block branch deletion and force-pushes (`deletion`, `non_fast_forward`).
   - Require linear history (`required_linear_history`).
   - Require pull requests before merging with unresolved review thread checks (`required_review_thread_resolution: true`).
   - Require CI status checks to pass.
   - Allow Repository Admin bypass (`actor_id: 5`, `RepositoryRole`) for solo emergency fixes or `but merge`.
2. **`protect-semver-tags` (Tag Ruleset on `refs/tags/v*`)**:
   - Make published SemVer tags (`vX.Y.Z`) immutable (`deletion`, `update`, `non_fast_forward`).

## Versioning, Changelogs & Releases

- Use **SemVer** tags (`vX.Y.Z`).
- Automate releases via `release-please` (`reusable-release-please.yml`): merges on `main` maintain a Release PR that updates `CHANGELOG.md`, bumps versions, tags `vX.Y.Z`, and publishes a GitHub Release categorized by `.github/release.yml`.
- For pre-1.0 repositories, keep `"bump-minor-pre-major": true` and `"bump-patch-for-minor-pre-major": true` in `release-please-config.json` so `feat:` and `fix:` commits bump patch versions, and leave Release PRs open to batch work until ready to publish.

## Security & Labels

- **Security controls**: `rules github apply` enables Dependabot vulnerability alerts, automated security fixes, and private vulnerability reporting (on public repos); enable Secret Scanning + Push Protection in GitHub repository security settings.
- **Workflow permissions**: Default `GITHUB_TOKEN` to `read`, while enabling `can_approve_pull_request_reviews` where automation (`release-please`) creates PRs.
- **Standard labels**: `feat`, `fix`, `docs`, `refactor`, `perf`, `chore`, `ci`, `security`, `breaking`, `dependencies`, `needs-triage`, `slop-review`, `slop-override`, `stack`.
- **Duplicate default pruning & auto-labeling**: `rules github apply` prunes redundant GitHub default labels (`bug`, `documentation`, `enhancement`) and keeps `good first issue` / `help wanted` / `question` / `duplicate` / `wontfix` intact. Omit `--label` when calling `gh pr create` so `reusable-pr-labeler.yml` applies labels and auto-assigns the PR author cleanly on `opened` without triggering a `labeled` concurrency cancellation (add extra labels afterward via `gh pr edit` if needed). `reusable-stack-guard.yml` enforces bottom-up merging for stacked PRs.
- **Maintainer Issues & Saved Views**: Use GitHub Issues (`Bug`, `Feature`, `Task`) + `Closes #<n>` for deferred ideas, multi-PR specs, and durable agent briefs, while skipping Projects and Milestones unless explicitly needed. Recommended personal dashboard (`github.com/issues`) Saved Views:
  - Bugs: `owner:drktgh is:open type:Bug`
  - Features: `owner:drktgh is:open type:Feature`
  - Needs Triage / Slop: `owner:drktgh is:open (label:needs-triage OR label:slop-review)`
  - Active PR Stacks: `owner:drktgh is:pr is:open label:stack`

## Declarative Provisioning (`rules github apply`)

Apply all GitHub settings, security controls, labels, and rulesets in one idempotent command:

```sh
bunx github:drktgh/rules github apply --repo owner/name
bunx github:drktgh/rules doctor --github --repo owner/name
```

## Examples

### Good PR Title & Body

```markdown
Title: feat(ts): support interactive oxlint or biome selection

## Summary

Adds `--ts-linter <oxlint|biome>` and an interactive TTY prompt during
`rules init` so projects can pick Oxlint + Oxfmt (default) or Biome.

## Related Issues

Closes #18

## Testing & Verification

- [x] Added or updated unit/integration tests
- [x] Ran `ast-grep scan --error` with zero findings
- [x] Verified commit subjects and PR title follow Conventional Commits
```

### SemVer Tags

- **Good**: `v0.1.0`, `v1.2.3`, `v2.0.0-rc.1`
- **Bad**: `1.2.3` (missing `v` prefix), `release-1` (not SemVer), `v1.2` (missing patch version)

### Applying Governance With Custom Status Checks

```sh
bunx github:drktgh/rules github apply \
  --repo drktgh/rules \
  --checks "commits / Validate Conventional Commits,Test and Scan ast-grep Rules,CLI Tests and Build Check"
```
