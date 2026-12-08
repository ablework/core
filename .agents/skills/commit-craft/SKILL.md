---
name: commit-craft
description: >-
  Write Conventional Commits (<= 72 char subject, blank separator line,
  72-char wrapped why-focused body) and external contributor AI attribution trailers.
---

# Commit Craft

Use this skill whenever crafting commit messages, PR titles, or amending commit history.

## Checklist

1. **Subject**: `<type>(<optional-scope>): <imperative subject>` (`<= 72` chars, lowercase type/scope, no trailing period).
   - Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
2. **Separator**: Put exactly one blank line between subject and body.
3. **Body**: Wrap prose lines at 72 characters (URLs, fenced code blocks, Markdown tables, and trailers are exempt). Explain *why*, not just what changed.
4. **Trailers**: Use `BREAKING CHANGE: <summary>`, `Closes #<n>`, `Refs #<n>`.
5. **AI Attribution Policy**: Repository owners and maintainers do **not** add `Generated-by:`, `Assisted-by:`, or PR AI disclosure sections on their commits or PRs. Non-owner, non-maintainer contributors (and agents on their behalf) MUST disclose honestly via `Generated-by: <Harness (Model)>` (solely/mostly agent-authored) or `Assisted-by: <Harness (Model)>` (human-driven with AI assistance); never use `Co-authored-by:` for AI tools (reserve `Co-authored-by:` for humans).

See `.rules/core/commits.md` for full Good vs. Bad examples.
