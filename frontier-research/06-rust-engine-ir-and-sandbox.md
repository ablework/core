# 06 — Next-Generation Pure-Rust Engine, IR & Sandboxed Concolic Ecosystem

Workspace baseline: `oxc_* = 0.158.0` (with `oxc_semantic` `features = ["cfg"]` already enabled in `Cargo.toml`), `rayon`, `regex`, `serde`, license **`MIT OR Apache-2.0`**.

---

## 1. OXC Capabilities & The 2-Tier Hybrid IR Architecture

All `oxc_*` crates are **MIT-licensed** and already pinned at `0.158.0`:

| OXC Crate | Key APIs | Deobfuscation Value | Caveats |
|---|---|---|---|
| **`oxc_semantic` + `oxc_cfg`** | `Semantic::cfg() -> Option<&ControlFlowGraph>`, `BasicBlock`, `Instruction`, `EdgeType` (`Normal`, `Jump`, `Error`, `Finalize`, `Unreachable`), backed by `petgraph::Graph` | Instant control-flow topology, reachability, try/finally error edges, and `petgraph::algo::dominators::simple_fast`—already enabled in `Cargo.toml:55`! | Linter-grade AST-node-level CFG (`NodeId` pointers, not 3-address SSA); cannot directly represent $\phi$ nodes or sub-expression order. |
| **`oxc_ecmascript`** | `ConstantEvaluation<'a>`, `MayHaveSideEffects<'a>`, `IsLiteralValue`, `ToBoolean`, `ToInt32`, `ToUint32`, `ToPrimitive`, `ToJsString` | **High-value replacement** for hand-rolled `literals.rs`/`purity_expr.rs`. 100% ECMA-262-accurate folding (`-0`, `NaN`, `Infinity`, `BigInt`, `+""`, `![]`, `~-1`) wired to `Scoping`. | Requires implementing `ConstantEvaluationCtx` / `MayHaveSideEffectsContext` over `oxc_semantic::Scoping`. |
| **`oxc_traverse` + `AstBuilder`** | `Traverse<'a>`, `TraverseCtx<'a>`, `ctx.ancestry`, `ctx.scoping_mut()`, `ctx.ast` | In-place AST mutation in a single arena—zero re-parsing between local passes. | Replaced nodes stay in arena until drop; structural declaration edits require keeping `Scoping` in sync or rebuilding `Semantic`. |
| **`oxc_minifier`** | `Compressor`, `PeepholeFoldConstants`, `PeepholeRemoveDeadCode`, `PeepholeReplaceKnownMethods` | Mature peephole/DCE reference (powers Rolldown). | **Do NOT call `Minifier::minify`:** it re-obfuscates readability (`true`→`!0`, `if(a)b()`→`a&&b()`, joins statements into `SequenceExpression`s). Mine `oxc_ecmascript` + selective DCE/known-method ideas only. |
| **`oxc_codegen`** | `Codegen::new().with_options(...)` | Fast spec-accurate JS emission with exact precedence/parenthesization. | Already used in `format/pretty.rs`. |

### Architecture Trade-Off: Why a 2-Tier Hybrid Beats Both Text-Splicing and Whole-Program IR

| Representation | Strengths | Fatal Weaknesses | Verdict in Next-Gen `crates/deobfuscate` |
|---|---|---|---|
| **Text-Span `Edit` Patches** (current `edits.rs`) | Preserves untouched text; simple provenance mapping (`SpanMap`). | Non-composable (`overlaps_any` blocks passes within a round); forces 2× whole-file parse+semantic per round; cannot cleanly express CFG restructuring or SSA dataflow. | **Retire** from the core loop (or keep optional surgical mode). |
| **Mutable OXC AST (`oxc_traverse`)** | Zero re-parse across local passes; exact JS syntax; instant `oxc_ecmascript` access. | Clumsy for SCCP, def-use across branches/loops, dead-store elimination, CFF unflattening, and VM devirtualization. | **Tier 1 Spine:** Parsing, AST cleanup (bracket→dot, sequence splitting, IIFE/proxy inlining, transpiler reversal, renaming), and `oxc_codegen` output. |
| **Selective Per-Function SSA `JSIR`** (via `petgraph` + `oxc_cfg`) | Unlocks Wegman–Zadeck SCCP, dominator/post-dominator trees, $k$-switch AI CFF, `tnum × Interval` abstract interpretation, DSE, Pushan VM lifting, and Ramsey relooping. | Lowering *every* clean function risks unnecessary churn on `with`/`eval`/complex closures. | **Tier 2 Selective Lifting:** Lift *only* functions flagged as obfuscated (CFF switches, high MBA density, opaque predicates, VM interpreter loops), optimize in SSA `JSIR`, and emit clean OXC ASTs via `AstBuilder`. |

---

## 2. E-Graphs, Datalog & Term Rewriting Crates in Rust

| Crate | Version | License | Concrete Capabilities | Fit for `crates/deobfuscate` |
|---|---|---|---|---|
| **`egglog`** (`egraphs-good/egglog`) | `3.0.0` | **MIT** | Combines **e-graphs + Datalog + lattice functions** with relational e-matching and custom Rust primitives. Encodes bitwidth/Int32 provenance facts + MBA algebraic rules in one engine without `Analysis` boilerplate. | **Top Pick for MBA + Joint Relational Simplification.** Feed *pure* expression subgraphs from `JSIR`/AST into `egglog` with cost-based extraction. Avoid feeding imperative side-effecting JS directly. |
| **`egg`** (`egraphs-good/egg`) | `0.11.x` | **MIT** | Pure-Rust typed `EGraph<L, N>`, `rewrite!` macros, custom `Analysis` trait. Lighter dependency footprint than `egglog`. | Clean upgrade over `mba_egraph.rs`'s hand-rolled e-graph if a minimal pure-Rust typed API is preferred over `egglog`'s DSL. |
| **`ascent`** | `0.8.0–0.8.1` | **MIT** | Proc-macro Datalog (`ascent!`, `ascent_par!` with **Rayon** parallelism) with first-class **lattices**, stratified negation, and custom indices. Zero runtime parsing overhead. | **Top Pick for Whole-Program Static Analysis:** Andersen/Steensgaard points-to (`Jelly`-style), callgraph, purity/escape, decoder reachability, and interprocedural lattice propagation. |
| **`crepe`** | `0.2.0` | **MIT OR Apache-2.0** | Clean proc-macro Datalog (`crepe!`), semi-naive evaluation. | Simpler relational Datalog, but lacks `ascent`'s lattices and Rayon parallelism. |
| **`cranelift-isle`** | `0.12x+` | **Apache-2.0 WITH LLVM-exception** | Build-time `.isle` compiler generating zero-overhead Rust `match` trees with lazy extractors (match directly over OXC AST/`JSIR` without cloning!). | High-leverage option for declarative peephole / VM opcode / transpiler-reversal rule suites once rules exceed ~50–100 handwritten arms. |

---

## 3. Pure-Rust / Bindable SMT, SAT & Abstract Domains

### 3.1 SMT & SAT Solvers

| Crate | Version | License | Pure Rust? | Role |
|---|---|---|---|---|
| **`oxiz`** (`cool-japan/oxiz`) | `0.3.4` | **Apache-2.0** | **Yes (100% Pure Rust, WASM/`no_std`)** | Default pure-Rust SMT (`QF_BV`, LIA/LRA, EUF, Arrays). Use with strict timeouts/step budgets on backward-sliced `JSIR` opaque predicates (`k <= 25` instructions), cross-checked by tests. |
| **`varisat`** | `0.2.2` | **MIT OR Apache-2.0** | **Yes** | Mature incremental CDCL SAT solver (`Solver::assume` + LRAT proofs) if building a tiny custom 32-bit bit-blaster without a full SMT stack. |
| **`bitwuzla`** (`libbitwuzla-sys`) | `0.11.0` | **MIT** | No (C++ FFI) | World-class `QF_BV` + `QF_FP` (exact IEEE-754 `f64`!) solver. Ideal **opt-in Cargo feature** (`smt-bitwuzla`) for hard VM predicates and Alive2/TurboTV rule verification. |
| **`z3` / `rsmt2`** | `0.25.0` / `0.16.x` | **MIT** / **MIT OR Apache-2.0** | `z3`: C++; `rsmt2`: Pure Rust client | `z3` adds string theory (`QF_S`); `rsmt2` spawns external `z3`/`bitwuzla` over stdio with **zero C++ compile cost**. |
| **`splr`** | `0.17.x` | **MPL-2.0** | Yes | **Avoid:** weak-copyleft MPL-2.0 conflicts with our permissive `MIT OR Apache-2.0` tree. |

Define a thin internal trait `PredicateSolver` with default pure-Rust abstract interpretation + `oxiz` (`smt-pure`), and optional `smt-bitwuzla` / `smt-external` features.

### 3.2 Zero-Dependency In-Crate Abstract Domains (~500–800 LOC)
Because crates.io lacks a standard Apron/Goblint/tnum library, implement a compact reduced-product domain directly in `crates/deobfuscate` (`src/analysis/domain.rs`), usable both in `JSIR` worklists and `ascent` lattices:
1. **`JsTypeBitset`:** `Undefined | Null | Bool | Int32 | Float64 | String | Object | Function | Array | Symbol | BigInt`.
2. **`Tnum` (`{ value: u32, mask: u32 }`):** Formally verified Linux eBPF tristate bit domain (~200 LOC, `Copy`), with exact transfer functions for `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`, `+`, `*`.
3. **`Interval` (`[lo, hi]` for i32 & f64) + `Congruence` (`a*Z + b`):** Catches parity/modulo/range predicates (`(x*(x+1)) % 2 === 0`, `7*y*y - 1 !== x*x`).
4. **`StringDomain`:** `Bottom | ConstSet(SmallVec<String, 8>) | PrefixSuffix { prefix, suffix, len: Interval } | Top`.
5. **Reduced Product Exchange:** `Tnum` low bit `0` ⇒ `Congruence(2, 0)`; `Interval [c, c]` ⇒ `Tnum(c, 0)`; `JsTypeBitset::Int32` enables modular arithmetic safely.

---

## 4. Pure-Rust WASM Stack & Fuel-Metered Sandboxing

| Crate | Version | License | Role & Concrete Sandboxing APIs |
|---|---|---|---|
| **`wasmparser`** | `0.263.x` | **Apache-2.0 / MIT** | Zero-copy streaming WASM parser (`Parser::new(0).parse_all(bytes)`): extracts `table`, `elem`, `data`, `import`, `export`, and function bodies. |
| **`wasmprinter`** | `0.262.x` | **Apache-2.0 / MIT** | Disassembles WASM to readable WAT text. |
| **`walrus`** | `0.28.x` | **MIT OR Apache-2.0** | Mutable high-level WASM IR for dead-function stripping and instrumentation. |
| **`wasmi`** | `1.x–2.x` | **MIT OR Apache-2.0** | **Best Choice for Sandboxed WASM Execution.** 100% pure-Rust register interpreter (zero JIT, zero `unsafe` `mmap`/`W^X` surface, SIMD support):<br>• `Config::consume_fuel(true)` + `Store::set_fuel(budget)` → deterministic `OutOfFuel` trap.<br>• `StoreLimitsBuilder::new().memory_size(max_bytes).tables(n).instances(1).build()` → strict RAM cap.<br>• Empty `Linker::new(&engine)` (zero WASI/host imports) or stubbed host tracers for linear-memory decryption. |
| **`wasmtime`** | `50.x+` | **Apache-2.0 WITH LLVM-exception** | Cranelift JIT with fuel/epoch limits; pulls heavy JIT/compile overhead only warranted if running millions of WASM VM iterations. |

---

## 5. Opt-In Embedded JS Sandboxes for Concolic / Trace-Assisted Lifting

Gated behind opt-in Cargo features (`sandbox-boa`, optional `sandbox-quickjs`) and CLI flags (`--allow-sandbox`), never executed under default pure-static runs:

| Criterion | **`boa_engine`** (`0.21–0.22+`) | **`rquickjs`** (`0.14.0`, QuickJS-NG) | **`wasmi`** (WASM / QuickJS-in-WASM) | **`nova_vm`** / **`v8`/`deno_core`** |
|---|---|---|---|---|
| **Pure Rust?** | **Yes (100% pure Rust)** | No (C11 FFI) | **Yes (100% pure Rust)** | `nova_vm`: Rust; `v8`: massive C++ |
| **License** | **MIT OR Unlicense** | **MIT** | **MIT OR Apache-2.0** | `nova_vm`: **MPL-2.0** (avoid); `v8`: MIT |
| **ES Coverage** | >90% Test262 (`Proxy`, `BigInt`, `TypedArray`, `Reflect`, `Symbol`) | ~99%+ Test262 (ES2024+) | N/A (or 99% if hosting QuickJS-WASM) | `nova`: early; `v8`: ~100% |
| **Isolation & Clock** | Zero FS/Net/OS by default; **`FixedClock`** (`Clock` trait defeats timing anti-debug!) | Zero FS/Net unless registered; override `Date`/`performance` in JS | Zero host imports = mathematically isolated | `v8`: huge C++ attack surface + 10–25m build |
| **Step & RAM Limits** | `RuntimeLimits` (`set_loop_iteration_limit`, `set_recursion_limit`, `set_stack_size_limit`). **Gap:** no native heap byte limit—must cap `repeat`/`Array`/`TypedArray` constructors or thread limits. | **`set_interrupt_handler`** + **`set_memory_limit(bytes)`** + `set_max_stack_size(bytes)` | **Exact `consume_fuel` + `StoreLimitsBuilder::memory_size(bytes)`** | Avoid |
| **Hooks & Tracing** | Override `eval`/`Function`; ES `Proxy` DOM/env traps logging property reads; OXC AST trace hooks | Same JS `Proxy` + `eval`/`Function` + OXC AST trace hooks | Host stub tracers + `walrus` instrumentation | — |

### Recommended "Zero-Trust Dual Sandbox" Pattern
1. **Default Opt-In Pure-Rust Sandbox (`sandbox-boa`):** `boa_engine` configured with `FixedClock`, strict `RuntimeLimits`, overridden recording `eval`/`Function` sinks, ES `Proxy` wrappers on stubbed browser/Node globals (`window`/`document`/`navigator`), patched allocation-cap guards on `String.prototype.repeat`/`Array`/`TypedArray`, and **OXC-AST-injected trace hooks** (`__trace_pc(pc, op, regs)`) for trace-assisted VM lifting (note: OXC AST instrumentation traces the obfuscator's *custom* VM directly without touching `boa` internals, while neutralized `toString` guards stay clean).
2. **Hard-Memory-Capped Fallback (`sandbox-quickjs` or QuickJS-in-`wasmi`):** `rquickjs` for ~99% ES conformance + hard `set_memory_limit` in ~1–2 MB C footprint, or compiling QuickJS-NG to `.wasm` inside `wasmi` for zero native C FFI alongside deterministic fuel and RAM limits.

*(Explicitly avoid `swc`—duplicates OXC; `splr`/`nova_vm`—MPL-2.0; `v8`/`deno_core`—prohibitive compile/binary weight; raw `oxc_minifier`—degrades readability.)*
