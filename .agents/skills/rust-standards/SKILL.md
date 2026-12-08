---
name: rust-standards
description: >-
  Write strict idiomatic Rust with mandatory tracing diagnostics, pedantic clippy,
  no .unwrap()/dbg!()/println!/log::*, and cargo nextest.
---

# Rust Standards

Use this skill when writing or reviewing Rust crates.

## Checklist

1. **Mandatory `tracing`**: Use `tracing::{trace,debug,info,warn,error}` and `#[tracing::instrument]` for all logging and debugging. Never use `println!`, `eprintln!`, `dbg!`, or `log::*`.
2. **Error handling**: Propagate errors with `?` / `.ok_or_else(...)`; never use `.unwrap()`, `todo!()`, or `unimplemented!()` in non-test code. Use `thiserror` for library errors.
3. **`unsafe` invariants**: Document every `unsafe` block with `// SAFETY: ...`.
4. **Verify**: Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo nextest run`, and `ast-grep scan --error`.
5. **Build speed**: Trim crate features (`default-features = false`), tune `[profile.dev]`/`[profile.release]` in `Cargo.toml`, measure slow builds with `cargo build --timings`, and keep `mold`/`sccache` machine-local in `~/.cargo/config.toml`.

See `.rules/rust/rules.md` for examples.
