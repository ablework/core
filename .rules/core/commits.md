# Commit Message Rules

All commits and pull request titles MUST follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/).

## Format

```text
<type>(<optional-scope>): <imperative subject>

[optional body]

[optional footer(s)]
```

## Rules

1. **Allowed `<type>` values**:
   - `feat`: A new feature
   - `fix`: A bug fix
   - `docs`: Documentation only changes
   - `style`: Formatting or whitespace changes with no semantic impact
   - `refactor`: Code change that neither fixes a bug nor adds a feature
   - `perf`: Performance improvement
   - `test`: Adding or updating tests
   - `build`: Build system or dependency changes
   - `ci`: CI configuration and workflow changes
   - `chore`: Maintenance tasks that do not modify `src` or `test`
   - `revert`: Reverts a previous commit
2. **Scope**: Lowercase identifier matching `[a-z0-9._/-]+` (e.g., `cli`, `effect-ts`, `rust/tracing`).
3. **Subject**:
   - Imperative mood ("add", "fix", "enforce", not "added" or "fixes").
   - Maximum 72 characters for the entire first line (`type(scope): subject`).
   - Do not end with a trailing period (`.`).
4. **Breaking changes**: Append `!` before `:` (e.g., `feat(cli)!: drop legacy config`) and/or include a `BREAKING CHANGE:` footer.
5. **Atomicity**: Keep commits small, focused, and aligned with a single virtual branch/lane in GitButler.
6. **Pull requests**: PR titles must also pass the Conventional Commits format check in CI.

## Commit Body & Wrapping

1. **Blank separator line**: Separate the subject from the body with exactly one blank line (enforced by `.githooks/commit-msg` and CI).
2. **72-character wrap**: Wrap prose lines in the body at **72 characters**. URLs (`http://`/`https://`), fenced code blocks (```` ``` ````), Markdown tables (`| ...`), and trailers are exempt.
3. **Explain *why*, not *what***: Require a concise body explaining motivation, trade-offs, or invariants for non-trivial `feat`, `fix`, `refactor`, and `perf` commits. Trivial `docs`, `chore`, or `style` changes may omit the body.

## Footers & Trailers

Use standard trailers at the end of the commit message after a blank line:

- `BREAKING CHANGE: <summary>` — Documents incompatible API/CLI/behavior changes.
- `Closes #<n>` — Links and auto-closes an issue when merged into the default branch.
- `Refs #<n>` — References a related issue without closing it.

### AI Attribution (External Contributors)

Keep the accountable human as Git `Author:` and reserve `Co-authored-by:` strictly for human co-authors (GitHub adds both `Author:` and `Co-authored-by:` emails to the repository's **Contributors** sidebar).

For AI coding tools, repository owners and maintainers do **not** add `Generated-by:` / `Assisted-by:` trailers or PR AI disclosure sections to their commits or PRs. External contributors (`contributor` role, neither repository owners nor maintainers) MUST disclose AI involvement honestly using one of two trailers:

- **`Generated-by: <Harness (Model)>`** — when the AI agent authored virtually the entire change and the human prompted/reviewed it:

```text
Generated-by: Antigravity (Gemini)
```

- **`Assisted-by: <Harness (Model)>`** — when the human drove/wrote the change with AI assistance:

```text
Assisted-by: Claude Code (Claude)
```

## Examples

### Good

Trivial single-line commit:

```text
docs(readme): add oxlint and biome setup commands
```

Non-trivial commit with blank line, 72-char wrapped "why" body, and trailer:

```text
fix(hook): exempt URLs and trailers from body wrap limit

Long reference URLs and Git trailers frequently exceed 72 characters
and cannot be split across lines without breaking tooling. Exempting
those lines preserves readable prose wrapping without false positives.

Closes #42
```

Breaking change commit:

```text
feat(cli)!: default TypeScript linter to oxlint

Switch the default linter template from Biome to Oxlint + Oxfmt while
keeping Biome selectable via --ts-linter biome.

BREAKING CHANGE: Non-interactive `rules init --stacks ts` now writes
`.oxlintrc.json` and `.oxfmtrc.json` unless `--ts-linter biome` is set.
```

Body with exempt fenced code block:

````text
docs(ts): document oxlint and oxfmt verification scripts

```sh
bunx oxlint --deny-warnings && bunx oxfmt --check .
```
````

### Bad

```text
# Fails hook: trailing period on subject
feat(cli): add sync command.

# Fails hook: subject exceeds 72 total characters
refactor(very-long-scope): keep total subject within seventy two characters

# Fails review: past tense instead of imperative mood
feat(cli): added sync command

# Fails review: vague subject
fix: stuff

# Fails hook: missing blank line between subject and body
fix(sync): handle empty manifest
The manifest reader crashed when files was omitted.

# Fails hook: prose body line exceeds 72 characters
feat(ci): add workflow

This prose sentence is intentionally longer than seventy-two characters so the commit-msg hook rejects it.

# Fails hook: AI Co-authored-by trailer pollutes GitHub Contributors
fix(cli): parse empty flags

Assisted-by is required for AI tools instead of Co-authored-by.

Co-authored-by: Claude <noreply@anthropic.com>
```
