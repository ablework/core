# CI & Governance Rules

## Reusable Workflows

Repositories consuming `drktgh/rules` should delegate core PR and release governance to the shared reusable GitHub Actions workflows:

- `drktgh/rules/.github/workflows/reusable-commits.yml@main` — Validates PR titles, commit subjects, and commit body formatting.
- `drktgh/rules/.github/workflows/reusable-ast-grep.yml@main` — Runs `ast-grep scan --error` against the repository's `sgconfig.yml`.
- `drktgh/rules/.github/workflows/reusable-ts.yml@main` — Runs Bun setup, Oxlint+Oxfmt or Biome, `tsc --noEmit`, and tests.
- `drktgh/rules/.github/workflows/reusable-go.yml@main` — Runs `gofmt`, `go vet`, `golangci-lint`, and `go test -race`.
- `drktgh/rules/.github/workflows/reusable-rust.yml@main` — Runs `rustfmt`, `cargo clippy -D warnings`, and Cargo tests with `rust-cache`.
- `drktgh/rules/.github/workflows/reusable-dependency-review.yml@main` — Blocks PRs introducing high/critical vulnerable dependencies.
- `drktgh/rules/.github/workflows/reusable-pr-labeler.yml@main` — Automatically derives Conventional Commit, path, and `stack` labels and assigns the PR author when unassigned.
- `drktgh/rules/.github/workflows/reusable-stack-guard.yml@main` — Enforces bottom-up merging for stacked PRs targeting non-default parent branches.
- `drktgh/rules/.github/workflows/reusable-release-please.yml@main` — Automates SemVer Release PRs, `CHANGELOG.md`, `vX.Y.Z` tags, and GitHub Releases.
- `drktgh/rules/.github/workflows/reusable-attest.yml@main` — Generates SLSA build provenance attestations for release artifacts.

## GitHub Actions Hardening

1. **SHA-pinned actions**: Pin every third-party `uses:` action to its full 40-character commit SHA with a trailing version comment (`# vX.Y.Z`), kept fresh by Dependabot (`github-actions`).
2. **Least-privilege permissions**: Declare `permissions: contents: read` at the workflow top level; escalate narrowly at the job level only when required (e.g., `contents: write`, `pull-requests: write`, `id-token: write`, `attestations: write`).
3. **PR concurrency cancellation**: Set `concurrency` with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` so superseded PR pushes do not waste runner minutes.
4. **Job timeouts**: Set an explicit `timeout-minutes` on every job.

## Artifacts & Provenance

1. **Short CI retention**: Ephemeral CI/test/coverage artifacts uploaded via `actions/upload-artifact` must set `retention-days: 7` (never leave the 90-day default).
2. **Release artifacts & SLSA provenance**: Publish distributable binaries/packages as GitHub Release assets and attest them via `actions/attest-build-provenance` (`reusable-attest.yml`).

## Integrity & Enforcement

1. **Never weaken checks to pass CI**: Do not disable rules globally, relax compiler strictness, delete failing tests, or pass `--no-hooks` / `--no-verify`.
2. **Targeted suppressions only**: If an exceptional case genuinely requires bypassing a rule, use the narrowest possible inline suppression with a clear comment explaining *why* it is safe.
3. **Zero-warning policy**: Treat linter, compiler, `ast-grep`, and formatter failures as build errors in CI.
4. **Local parity**: Run the same checks locally (`ast-grep scan --error`, test suite, typechecker/linter) before pushing via `but push`.
