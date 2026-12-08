# Ablework Core — Pure-Rust JS/TS Analysis & Deobfuscation Engine

**A standalone pure-Rust workspace for JavaScript/TypeScript parsing, static deobfuscation, browser-extension auditing, and security triage (`analyzer`).**

---

## Capabilities

- **Oxc-backed JS/TS parsing (`syntax`)**: `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`.
- **Static deobfuscation & bundle recovery (`analyzer deobfuscate` / `crates/deobfuscate`)**: multi-bundler extraction (Webpack, esbuild, Rollup/Vite, Turbopack, Metro, Browserify, Bun SFE, GTM), bounded ECMA-262 evaluation (`Value::Unknown` partial folding, `Proxy`, `with`, `BigInt`, WebCrypto), Braun SSA + Ramsey/SAILR CFG structuring, SiMBA/GAMBA/`egg`/`oxiz` MBA & opaque-predicate elimination, Pushan/`VMSpec` VM & CPS devirtualization, transpiler reversal, stego/polyglot carving, and `wasmparser`/`wasmprinter` lifting (plus opt-in `--features wasm-eval` `wasmi` mode). See [`crates/deobfuscate/ARCHITECTURE.md`](crates/deobfuscate/ARCHITECTURE.md).
- **Geist vulnerability analyzer (`analyzer geist` / `crates/geist`)**: environment-aware static taint & guard auditing across Browser, Node, Bun, WebExtensions, and Electron with hot-loadable `.geist` (S-expr) and `.json` rule packs.
- **Fast baseline scanner (`analyzer scan` / `crates/engine` + `crates/rules`)**: built-in AST rules, JSON config, baselines, git diff scoping, inline suppressions, and Pretty/JSON/SARIF 2.1.0 reporters.
- **Extensions, HAR, Signals, LSP & HTTP (`ext`, `har`, `signal`, `lsp`, `server`)**.

---

## Start Here

| Document | What it is |
|---|---|
| **[`ARCHITECTURE.md`](ARCHITECTURE.md)** | Crate dependency layers, modules, and build commands |
| **[`crates/deobfuscate/ARCHITECTURE.md`](crates/deobfuscate/ARCHITECTURE.md)** | Internal deobfuscator pipeline and pass layout |
| **[`GOAL.md`](GOAL.md)** & **[`JOURNAL.md`](JOURNAL.md)** | Hard soundness guarantees and chronological engineering log |
| **[`docs/`](docs/)** | Configuration, CI, HAR, LSP, and signal reference guides |
| **[`packs/`](packs/)** | Starter hot-loadable `.geist` and `.json` vulnerability manifests |
| **[`tools/README.md`](tools/README.md)** | Benchmark and semantic equivalence harnesses |

---

## Quick Start

Build the CLI binary (`analyzer`):

```sh
RAYON_NUM_THREADS=2 cargo build -j 2 -p cli
# Optional: enable fuel/memory-capped wasmi WASM decryptor execution (--wasm-eval)
RAYON_NUM_THREADS=2 cargo build -j 2 -p cli --features wasm-eval
```

Common commands:

```sh
# Recover a bundled or obfuscated JS file or browser extension
./target/debug/analyzer deobfuscate fixtures/deobfuscate/esbuild.js -o /tmp/recovered

# Agent-facing AST facts/search
./target/debug/analyzer helper facts fixtures/vulnerable/server.js --format json
./target/debug/analyzer helper search fixtures/vulnerable/server.js eval

# Run Geist vulnerability & taint analysis (with optional custom rule packs)
./target/debug/analyzer geist fixtures/vulnerable
./target/debug/analyzer geist src/ --pack packs/browser-extras.geist --pack packs/node-tls.json

# Baseline scan, rule catalog, extensions, HAR, signals, LSP, HTTP server
./target/debug/analyzer scan fixtures/vulnerable --format pretty
./target/debug/analyzer scan . --format sarif --output analyzer.sarif
./target/debug/analyzer rules
./target/debug/analyzer explain sec/ssrf
./target/debug/analyzer har summary capture.har
./target/debug/analyzer signal bundle.js
./target/debug/analyzer lsp
./target/debug/analyzer serve .
```

---

## Verification & Benchmarks

```sh
# Full workspace checks and tests
RAYON_NUM_THREADS=2 cargo check -j 2 --workspace --tests
RAYON_NUM_THREADS=2 cargo test -j 2 --workspace
RAYON_NUM_THREADS=2 cargo test -j 2 -p deobfuscate --features wasm-eval --lib

# Deobfuscator & Geist verification harnesses (after building cli)
node tools/test-verifier.mjs
node tools/semantic.mjs
node tools/bench-families.mjs --analyzer target/debug/analyzer
node tools/bench-geist.mjs --analyzer target/debug/analyzer
node tools/bench-cve.mjs --self-test --analyzer target/debug/analyzer
```
