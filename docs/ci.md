# CI

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings at or above `failOn` |
| `1` | At least one finding at or above `failOn` |
| `2` | Usage, configuration, baseline, or scan-root error |

Use `--format sarif --output analyzer.sarif` for code-scanning uploads and
`--format json` for custom policy steps.

## Diff-aware scanning

```sh
analyzer scan --changed                 # staged + unstaged + untracked vs HEAD
analyzer scan --staged                  # index only
analyzer scan --base origin/main        # changes against a base ref
```

`--base` uses `git diff --relative <ref>`, so a scan rooted in a monorepo package sees
only paths under that package. Untracked files are included by `--changed`; use
`--staged` or `--base` for commit-oriented checks.

A typical pull-request policy:

```sh
git fetch --no-tags origin main:refs/remotes/origin/main
analyzer scan --base origin/main --format sarif --output analyzer.sarif
```

Baselines are orthogonal: `--base` narrows the files, while `--baseline` hides accepted
fingerprints. Combine them when adopting the scanner on an existing repository.

## GitHub Actions

```yaml
name: Analyze
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  analyze:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo build --release -p cli
      - run: |
          target/release/analyzer scan --base origin/main \
            --format sarif --output analyzer.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: analyzer.sarif
```

`fetch-depth: 0` is required for the base ref to resolve. For a monorepo, run the scan
with the package directory as the path so SARIF `artifactLocation.uri` values stay
relative and stable.

## Machine-readable output

JSON summaries contain:

```json
{
  "filesDiscovered": 12,
  "filesScanned": 10,
  "findings": 3,
  "suppressed": 1,
  "baselined": 4,
  "issues": 0,
  "bySeverity": { "critical": 1, "high": 2, "medium": 0, "low": 0 }
}
```

Both JSON and SARIF output are deterministic byte for byte for the same inputs.
