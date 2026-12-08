# Rust Rules

## Toolchain & Verification

- **Formatting**: `cargo fmt --all -- --check` must pass with zero diff.
- **Linter**: Run `cargo clippy --all-targets --all-features -- -D warnings` with pedantic lints enabled (see `clippy.toml` template).
- **Tests**: Prefer `cargo nextest run` (or `cargo test --all-targets`).

## Mandatory Observability & Debugging (`tracing`)

- **`tracing` is mandatory** for all logging, diagnostics, and debugging (`tracing::trace!`, `tracing::debug!`, `tracing::info!`, `tracing::warn!`, `tracing::error!`, and `#[tracing::instrument]`).
- **Banned** in non-test code (`ast-grep`):
  - `println!` / `eprintln!` (`rust/no-println-use-tracing`)
  - `dbg!` (`rust/no-dbg-macro`)
  - `log::trace!` / `log::debug!` / `log::info!` / `log::warn!` / `log::error!` (`ast-grep`: `rust/no-log-crate-use-tracing`, auto-fixable to `tracing::*`)

## Safety & Error Handling

1. **No `.unwrap()` or `.expect()` in non-test code** (`ast-grep`: `rust/no-unwrap`, `rust/no-expect`): Propagate errors with `?`, convert `Option` with `.ok_or_else(...)`, or use explicit pattern matching.
2. **No `todo!()` or `unimplemented!()`** (`ast-grep`: `rust/no-todo-macro`): Complete the implementation or return a typed error.
3. **Typed Error Design**: Use `thiserror` for structured library/domain errors; reserve `anyhow` or `eyre` for binary entrypoints.
4. **`unsafe` Discipline**: Every `unsafe` block must carry an immediate `// SAFETY: ...` comment proving the invariants upheld.

## Compilation & Build Speed

1. **Portable `Cargo.toml` profiles**:
   - `[profile.dev]` `debug = "line-tables-only"` — cuts link times and `target/` size while preserving `file:line` backtraces.
   - `[profile.dev.build-override]` `opt-level = 3` — speeds up proc-macros (`serde`, `tracing`, `clap`, `sqlx`) and build scripts during dev builds.
   - `[profile.release]` `lto = "thin"` and `strip = "symbols"` (add `panic = "abort"` on binaries when unwinding is not needed).
2. **Dependency & workspace hygiene**:
   - Set `default-features = false` on heavy crates (`tokio`, `reqwest`, `serde`) and enable only required features.
   - Split large repositories into a Cargo workspace so sibling crates compile in parallel and untouched crates stay cached.
   - Keep generic functions thin by delegating heavy non-generic logic to concrete inner helpers, and profile bottlenecks with `cargo build --timings`.
3. **Machine-local acceleration (`~/.cargo/config.toml`)**:
   - Keep custom linkers (`mold` / `lld`) and shared compiler wrappers (`sccache`) in `~/.cargo/config.toml` rather than committing a repo `.cargo/config.toml` that assumes host-specific tools. Using `sccache` shares compiled dependency artifacts across `but worktree` directories and parallel AI agents.

## Examples

### Good

```rust
#[tracing::instrument(skip(raw))]
fn parse_port(raw: &str) -> Result<u16, std::num::ParseIntError> {
    tracing::debug!(bytes = raw.len(), "parsing port");
    let port = raw.trim().parse::<u16>()?;
    tracing::info!(port, "parsed port");
    Ok(port)
}
```

### Bad

```rust
// Fails rust/no-println-use-tracing, rust/no-dbg-macro, rust/no-log-crate-use-tracing, and rust/no-unwrap
fn parse_port_bad(raw: &str) -> u16 {
    println!("parsing port");
    log::info!("still using log crate");
    dbg!(raw);
    raw.trim().parse::<u16>().unwrap()
}
```
