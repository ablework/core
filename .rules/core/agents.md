# AI Agent Behavioral & Enforcement Rules

These rules apply to all AI coding assistants operating in this repository (Antigravity, Claude Code, Codex, OpenCode, Pi, and any other agent).

## Core Behavior

1. **Read before editing**: Inspect target files, relevant `.rules/**/*.md` documents, and `.agents/skills/*/SKILL.md` before proposing or applying edits.
2. **Minimal, scoped diffs**: Keep changes strictly focused on the user's request; avoid unrelated refactors or formatting churn.
3. **Verify before claiming done**: Run the project's test suite, linter, and `ast-grep scan --error` after your final edit. Never fabricate or extrapolate tool output.
4. **Never weaken checks**: Never silence lints globally, relax compiler strictness, delete failing tests, or pass `--no-hooks` / `--no-verify`.
5. **Inspect real sources**: Read actual documentation, schemas, and `--help` output rather than guessing CLI flags or library APIs.
6. **Clarify ambiguity**: Ask concise, targeted questions when requirements are genuinely ambiguous instead of silently assuming.

## Automated Guardrails

Repositories with agent enforcement enabled run shared lifecycle hooks (`.rules/hooks/guard.ts` and `.rules/hooks/policy.ts`):

- **`PreToolUse` (hard deny)**:
  - Blocks raw `git` write commands (`add`, `commit`, `push`, `pull`, `fetch`, `checkout`, `switch`, `merge`, `rebase`, `reset`, `stash`, `cherry-pick`, mutating `branch`) when `but` is available.
  - Blocks `--no-hooks` and `--no-verify` on both `but` and `git`.
  - Validates `but branch new <type>/<slug>` / `but commit -b <type>/<slug>` branch names and `but commit -m` Conventional Commit subjects.
  - Blocks accessing sensitive secret files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`), while allowing `.env.example`, `.env.sample`, and `.env.template`.
  - Scans `write_file`/`edit_file` payloads (and `.githooks/pre-commit` staged diffs) for leaked credentials or private key headers; annotate intentional test fixtures with `rules:allow-secret`.
  - Blocks catastrophic shell commands (`rm -rf /`, `rm -rf ~`, `curl|sh`, `wget|sh`, force-pushing `main`/`master`).
- **`PostToolUse`**: Scans edited files with `ast-grep scan --error` immediately after edits.
- **`Stop`**: Runs a final `ast-grep scan --error` gate before completing a turn (with a single-continuation loop guard).
- **`SessionStart`**: Injects active stacks, TypeScript linter, and verification reminders.

## External Contributors & AI Attribution

Contributors who are neither repository owners nor maintainers (and AI agents acting on their behalf) MUST:

1. Follow all repository rules in `AGENTS.md`, `CONTRIBUTING.md`, and `.rules/**/*.md`.
2. Enable local hooks (`git config core.hooksPath .githooks`) and run `ast-grep scan --error` before opening a PR. (Fork contributors without `but` installed may use standard `git` on their fork while strictly following `<type>/<slug>` branch naming and Conventional Commits.)
3. Disclose AI involvement honestly in commit trailers (`Generated-by: <Harness (Model)>` when agent-authored, `Assisted-by: <Harness (Model)>` when human-driven — never `Co-authored-by:` for AI tools) and in the PR template's AI Assistance Disclosure section.
