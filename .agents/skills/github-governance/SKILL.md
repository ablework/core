---
name: github-governance
description: >-
  Apply and follow drktgh GitHub standards: community files, squash-only PRs,
  protect-main & protect-semver-tags rulesets, release-please, and SHA-pinned CI.
---

# GitHub Governance

Use this skill when configuring a GitHub repository, editing workflows, preparing releases, or writing PRs.

## Standards

1. **Provisioning**: Run `bunx github:drktgh/rules github apply --repo <owner/name>` to configure squash-only merges, auto-delete branches, auto-merge, Dependabot alerts/fixes, private vulnerability reporting, standard labels, `protect-main`, and `protect-semver-tags`.
2. **Releases & Tags**: Use SemVer `vX.Y.Z` tags managed via `release-please` (`.github/workflows/release.yml`) and `.github/release.yml`. Keep `bump-minor-pre-major` and `bump-patch-for-minor-pre-major` enabled pre-1.0, and leave `release-please` PRs open to batch changes until ready to publish.
3. **Actions Hardening**: Pin third-party actions to full 40-char SHAs, use `permissions: contents: read`, set PR `concurrency`, set `timeout-minutes`, and keep CI artifacts at `retention-days: 7`.
4. **PR Labels & Issues**: Do not pass `--label` on `gh pr create` so `reusable-pr-labeler.yml` labels and auto-assigns the PR author cleanly on `opened` without cancelling the initial CI run (add extra labels afterward via `gh pr edit` if needed). Use native Issues (`Bug`/`Feature`/`Task`) + `Closes #<n>` for deferred or multi-PR work, and skip Projects and Milestones unless requested.

See `.rules/core/github.md` and `.rules/core/ci.md` for full details.
