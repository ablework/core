# AGENTS.md — `ablework/core`

## 1. Workspace Overview & Current Status
- **`ablework/core`** (`/home/drktgh/github/ablework/core`): standalone pure-Rust JavaScript/TypeScript static analysis, deobfuscation, browser-extension auditing, and security triage workspace (14 crates in `crates/`; `analyzer` binary). TypeScript packages (`packages/*`) and `apps/thorn` remain separate in `/home/drktgh/github/drktgh/zeitgeist`.
- **Current status:** Post-N8 Frontier Upgrades **Phases N9, N10, N11, N12, and N13 are COMPLETE and verified** (`deobfuscate`: 332 lib + 1 `scale` default, 333 lib `--features wasm-eval`; all 14 workspace crates passing; `test-verifier.mjs` Recall 10/10, FPR 0/2; `semantic.mjs` PASS 3/3; `bench-families.mjs` 28/28 exec, 27/28 recovered, 27/28 signal-clean, avg 98/100; `bench-geist.mjs` 142/142 cases, 100.0% Precision/Recall, 0.0% FPR).
- **Remaining roadmap work:** **Only Phase N14 remains** (Blueprint H opt-in pure-Rust `sandbox-boa` / `--allow-sandbox` tier + CI/test-time Alive2/TurboTV-style `oxiz` SMT rewrite verification).

## 2. Authoritative Reading Order
1. [`GOAL.md`](GOAL.md) — **authoritative; wins on any conflict.**
2. [`ARCHITECTURE.md`](ARCHITECTURE.md) & [`crates/deobfuscate/ARCHITECTURE.md`](crates/deobfuscate/ARCHITECTURE.md) — crate dependency layers & internal deobfuscator pipeline.
3. [`DO.md`](DO.md) & [`JOURNAL.md`](JOURNAL.md) — phase plan/status and chronological engineering/benchmark log.
4. `frontier-research/` (`README.md`, `07-algorithm-blueprints.md`, `08-post-n8-roadmap-and-benchmarks.md`) — exact structs, bounds, blueprints, and benchmarks.

## 3. Hard Constraints (`GOAL.md`)
- **General-purpose only:** Zero file-specific, vendor-specific, or site-specific hacks anywhere in Rust crates.
- **100% static default tier:** The default pipeline MUST remain 100% pure Rust and 100% static (no Node.js/V8/browser execution, no network, no filesystem side effects, no wall-clock reads).
- **Opt-in secondary tiers only:** Dynamic/WASM execution MUST stay strictly gated behind BOTH Cargo features AND explicit opt-in CLI/options flags (`--features wasm-eval` + `--wasm-eval`; Phase N14 `--features sandbox-boa` + `--allow-sandbox`).
- **License hygiene (`MIT OR Apache-2.0`):** Zero MPL/GPL-only dependencies (forbidden: `splr`, `nova_vm`, `v8`, `deno_core`, `swc`, raw `oxc_minifier::Minifier::minify`). Audit transitive licenses via `cargo metadata` whenever adding crates.
- **Byte-identical determinism & performance:** Two runs on identical input must emit byte-identical outputs/manifests. Never use wall-clock timeouts inside solver or evaluator loops (use deterministic conflict, fuel, and step caps). Respect `tests/scale.rs` and the `GOAL.md` per-file budget `max(60, 60 * ceil(file_size_kb / 100))` seconds.

## 4. Build, Test & Benchmark Commands (WSL Low-RAM Defaults)
Always use `RAYON_NUM_THREADS=2` and `-j 1` on WSL to avoid host memory/disk spikes:

```sh
# Workspace typecheck
RAYON_NUM_THREADS=2 cargo check -j 1 --workspace --tests

# Core tests (default + opt-in wasm-eval)
RAYON_NUM_THREADS=2 cargo test -j 1 -p deobfuscate
RAYON_NUM_THREADS=2 cargo test -j 1 -p deobfuscate --features wasm-eval --lib
RAYON_NUM_THREADS=2 cargo test -j 1 -p cli -p geist -p signal -p ext -p syntax

# Build CLI & run unified benchmark/verification suite (inside benchmark/)
RAYON_NUM_THREADS=2 cargo build -j 1 -p cli
cd benchmark && bun run bench:all
```

## 5. Working Discipline & Known Hazards
- **Read economically:** Search with `rg -n` first and read only the needed 60–150 lines. Check [`crates/deobfuscate/ARCHITECTURE.md`](crates/deobfuscate/ARCHITECTURE.md) before adding helpers or passes; reuse existing modules (`cfg_dom.rs`, `analysis/domain.rs`, `analysis/smt.rs`, `extract/inflate.rs`, `oxc_semantic`, `oxc_ecmascript`).
- **Purity predicates (`purity_expr.rs` vs `util.rs`):** `analysis/purity_expr.rs::is_pure` answers "may a discarded comma arm be dropped?" and intentionally rejects `delete`, array/object spread, and class expressions. `util.rs::is_pure_expression` answers "may a callee be evaluated against modelled bindings?" and deliberately disagrees on bare identifiers and closures. **Never swap one for the other.**
- **SMT (`analysis/smt.rs` / `oxiz`):** Bitvector negation MUST be lowered as `0 - t` (`tm.mk_bv_sub(zero, t)`). Solver limits MUST use deterministic conflict caps (`MAX_SMT_CONFLICTS = 16_384`), never wall-clock time.
- **WASM (`extract/wasm.rs` / `wasmi 2.0.5`):** Keeping `default-features = false` requires `["stable", "std", "validate", "auto-dispatch", "prefer-btree-collections"]`; omitting `"auto-dispatch"` causes debug-build stack overflows on infinite-loop WASM.
- **`eval::Machine` partial eval & objects:** Preserve insertion-ordered object keys (ECMA-262 `OrdinaryOwnPropertyKeys`), guard all concrete folds against `Value::Unknown`, and share one prelude-initialized `Machine` per folding round.
- **Benchmarks (`benchmark/`):** All benchmark, semantic-equivalence, and verifier suites live under [`benchmark/`](benchmark/README.md). After rebuilding `cli`, run `cd benchmark && bun run bench:all` (or `bun run bench:families`, `bun run bench:corpus`, `bun run bench:geist`, `bun run bench:verifier`, `bun run bench:semantic`). Remove any temporary `recovered/` output before committing.
- **Documentation:** Record every landed phase, benchmark delta, design choice, and dead end in [`JOURNAL.md`](JOURNAL.md), and update [`crates/deobfuscate/ARCHITECTURE.md`](crates/deobfuscate/ARCHITECTURE.md) as modules evolve.

<!-- drktgh/rules:start -->
## Engineering Standards (`drktgh/rules`)

Active stacks: `core`, `ts`, `go`, `rust`
TypeScript linter & formatter: `oxlint + oxfmt`
Agent adapters: `antigravity`, `claude`, `codex`, `opencode`, `pi`

Follow the rules in the synced files below:

- [GitButler Workflow](.rules/core/git-butler.md): Require `but` for VCS mutations; ban raw git writes and `--no-hooks`.
- [Commit Messages](.rules/core/commits.md): Enforce Conventional Commits (`type(scope): subject`, <= 72 chars).
- [CI & Governance](.rules/core/ci.md): Use reusable governance workflows and preserve check integrity.
- [GitHub Governance](.rules/core/github.md): Community files, squash-only PRs, protected main & v* tags, release-please, SHA-pinned CI.
- [Agent Behavior](.rules/core/agents.md): Read first, minimal diffs, verify before done, external contributor AI attribution.
- [Repository Roles & Slop Policy](.rules/core/roles.md): GitHub-native roles, Assisted-by AI attribution, and tiered PR slop checks.
- [TypeScript Rules](.rules/typescript/rules.md): Bun-first, strict compiler flags, Oxlint+Oxfmt or Biome, no `any`, no `!`, no `console.log`.
- [Go Rules](.rules/golang/rules.md): Structured `log/slog`, wrapped errors, no `panic` or `context.TODO()`.
- [Rust Rules](.rules/rust/rules.md): Mandatory `tracing`, clippy pedantic, no `.unwrap()`, `dbg!()`, or `println!`.
- [GitButler CLI Skill](.rules/core/git-butler-skill/SKILL.md): Complete `but` CLI command, ID, and workflow reference.
- Progressive-disclosure skills are available under `.agents/skills/`.

Run static AST checks before committing: `ast-grep scan --error`.

### Updating & Verifying Standards

- Managed files listed in `.rules.json` are overwritten on sync; keep repo-specific notes outside the `drktgh/rules` markers in `AGENTS.md` and customize `.github/workflows/ci.yml` freely.
- Pull upstream rule updates: `bunx github:drktgh/rules sync`
- Verify local & GitHub governance health: `bunx github:drktgh/rules doctor`

### External Contributors & AI Attribution

- Enable local hooks (`git config core.hooksPath .githooks`) and verify `ast-grep scan --error` before opening a PR.
- Fork contributors without `but` installed may use standard `git` locally, provided branch names (`<type>/<slug>`) and Conventional Commits match repository standards.
- Repository owners and maintainers do **not** add `Generated-by:`, `Assisted-by:`, or PR AI disclosure sections on their commits or PRs; non-owner, non-maintainer contributors (and agents on their behalf) MUST disclose AI assistance via `Generated-by:` or `Assisted-by: <Tool (Model)>` commit trailers (never `Co-authored-by:` for AI tools) and the PR template checklist.
<!-- drktgh/rules:end -->
