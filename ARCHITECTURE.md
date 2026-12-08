# `ablework/core` Architecture

Pure-Rust JavaScript and TypeScript static analysis, deobfuscation, browser-extension auditing, and sandboxed gRPC backend workspace.

---

## 1. High-Level Map

```text
core/
├── Cargo.toml                 # Pure-Rust workspace (11 crates/*)
├── crates/                    # Foundation, recovery, security engines, storage, gRPC services, and workers
├── packs/                     # Hot-loadable `.geist` (Lisp) and `.json` vulnerability manifests
├── fixtures/                  # Unit, deobfuscator, signal, and geist-bench test fixtures
├── tools/                     # Verification & benchmark harnesses + ast-grep rules
├── frontier-research/         # Design blueprints & roadmap for core engine upgrades
└── docs/                      # Configuration, CI, and signal guides
```

---

## 2. Rust Workspace (`crates/`, 4 Dependency Layers)

Each crate belongs to one dependency layer so low-level parsing, storage, and static recovery stay isolated from scanning engines, gRPC services, and analyzer workers.

### Layer 1 — Primitives & Contracts (Leaf Crates)
| Crate | Role |
|---|---|
| `schema` | Shared canonical entity kinds, relations, identifier normalizers, and finding models (`schema::finding`) |
| `vault` | Per-target sandboxed virtual filesystem (`VPath`, SHA-256 content-addressed blobs, immutable snapshots, `DiskBackend` & `MemoryBackend`) |
| `graph` | Domain-agnostic SQLite property graph (`rusqlite`) with open validated kinds, relations, opaque entity IDs, and generic provenance evidence |
| `proto` | `.proto` schemas (`VaultService`, `GraphService`, `DomainService`) and generated `prost`/`tonic` messages, stubs, and descriptor sets |

### Layer 2 — Analysis & Code Recovery
| Crate | Role |
|---|---|
| `prism` | Oxc-backed JS/TS parsing, line index, module bindings, lightweight taint (`prism::syntax`), and deterministic technology/obfuscator/security signal fingerprinting (`prism::signal`) (`-> schema`) |
| `unveil` | Pure-Rust static JS/WASM deobfuscator (`eval::Machine`, `ascent` Datalog, Braun `JSIR` SSA, Janssen–Corporaal + Ramsey/SAILR CFG structurer, SiMBA/GAMBA + `egg` + `oxiz` MBA/opaque solver, Pushan + `VMSpec` VM devirtualizer, CPS defunctionalizer, multi-bundler/untranspile recovery, plus opt-in `--features wasm-eval` `wasmi` mode; `-> prism`) |
| `extension` | Multi-source browser extension store/archive manager (Chrome, Firefox, Edge, Safari), audit, diff, parity, lockfiles (`-> prism, unveil`) |
| `domain` | Scoped pure-Rust domain recon engine: CT/wordlist/permutation subdomains, DNS + wildcard/dangling-CNAME/TXT signals (`hickory-resolver`), TLS cert/SAN inspection (`tokio-rustls` + `x509-parser`), RDAP, governed Web Probing & Vault JS harvesting with WAF/bot-checkpoint detection (`egress.rs`, `web.rs`) (`-> graph, schema, vault`) |

### Layer 3 — Engines
| Crate | Role |
|---|---|
| `geist` | Environment-aware JS/TS vulnerability analyzer (`Browser`, `Node`, `Bun`, `WebExtension`, `Electron`) with built-in security rules (`geist::rules`: injection, secrets, crypto, inline suppressions), intra-file `SymbolId` taint, guard/origin-bypass auditing, automatic deobfuscation, cross-file & WebExtension relay flow resolution, and hot-loadable `.geist`/`.json` rule packs (`-> extension, prism, schema, unveil`) |

### Layer 4 — Services & Workers
| Crate | Role |
|---|---|
| `services` | Standalone `tonic` gRPC backend server hosting `VaultService` + `GraphService` + `DomainService` + v1 server reflection (`-> domain, graph, proto, vault`) |
| `worker` | gRPC analyzer client pulling sources from `VaultService`, running `unveil` + `prism::signal`, committing derived outputs back, and indexing facts into `GraphService` (`-> prism, proto, schema, unveil`) |

---

## 3. Low-Compute Build & Test Commands

```sh
RAYON_NUM_THREADS=2 cargo check -j 1 --workspace --tests
RAYON_NUM_THREADS=2 cargo test -j 1 --workspace
RAYON_NUM_THREADS=2 cargo test -j 1 -p unveil --features wasm-eval --lib
RAYON_NUM_THREADS=2 cargo build -j 1 -p services -p worker
```
