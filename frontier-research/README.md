# Frontier JavaScript Deobfuscation Research Corpus (`crates/deobfuscate` Post-N8)

**Target Crate:** `crates/deobfuscate` (`oxc_* = 0.158.0`, pure Rust, `MIT OR Apache-2.0`)  
**Baseline Audited:** Post-N8 (~38–41.8k LOC across core, passes, eval, extract, format, and tests)  
**Date:** 2026-11-28

---

## 1. Execution Boundaries & Design Contract

This research corpus defines the post-N8 evolution of `crates/deobfuscate` under explicit architectural boundaries:

1. **Primary Tier — 100% Pure-Rust Static Core (Default, `GOAL.md`-compliant):**
   - Zero execution of untrusted target JavaScript in Node.js, V8, or any headless browser; zero host filesystem, network, or clock access.
   - All advancements rely on static compiler/decompiler techniques implemented in Rust: `oxc_traverse` AST mutation, `oxc_ecmascript` ES-spec folding, selective per-function CFG/SSA IR (`JSIR`), `ascent` Datalog whole-program analysis, abstract interpretation (`Tnum × Interval × Congruence × StringDomain`), SiMBA/GAMBA + `egglog`/`egg` MBA simplification, Ramsey "Beyond Relooper" structuring, Pushan-style trace-free VM devirtualization, pure-Rust SMT (`oxiz`), and `wasmi` fuel-metered WASM analysis.
2. **Secondary Tier — Opt-In Pure-Rust Embedded Sandbox / Concolic Engine (`--allow-sandbox` / feature-gated):**
   - Strictly opt-in, compiled behind Cargo feature flags (`sandbox-boa`, optional `sandbox-quickjs` / QuickJS-in-`wasmi`).
   - Provides deterministic `FixedClock`, strict loop/recursion/memory limits, `eval`/`Function`/`Proxy` sink & property-read hooks, and MultiSE-style trace-assisted lifting for encrypted dynamic stages (`RGF`, runtime VM bootloaders, opaque hash dispatchers) and differential rollback verification.
3. **Explicit Non-Goal — No Core LLM / Neuro-Symbolic Tier:**
   - LLMs (`HumanifyJS`, `JsDeObsBench` LLM baselines, `CASCADE` Stage-4 naming) are treated purely as an external comparative baseline, not a core dependency of `crates/deobfuscate`. Deterministic local naming (`SymbolId` evidence + Source Map v3 VLQ + call-arg propagation) remains the built-in naming layer.

---

## 2. Post-N8 Baseline Scorecard

`crates/deobfuscate` already outclasses mainstream open-source JS deobfuscators (`webcrack`, `synchrony`, `REstringer`) on static safety, formal compiler passes, and security artifact breadth, while trailing specialized unbundlers (`wakaru`) and commercial VM reverse-engineering setups:

| Capability Track | Current Post-N8 Status | Frontier Gap |
|---|---|---|
| **String/Decoder/Packer Folding** | **Strong** — bounded `eval::Machine`, rotation loops, memo caches, `Proxy` `get`, JSFuck/JJ/AAEncode, RGF | `Allocator` leak (64 cap), `BTreeMap` key order, missing `Reflect`/`with`/`Symbol.toPrimitive`/getters/`crypto.subtle`/partial eval (`Value::Unknown`) |
| **MBA & Opaque Predicates** | **Strong** — 1–2 var SiMBA + bounded `mba_egraph` (4 vars, 512 eclasses) + 4-domain prover | 3–4 var Fast Möbius SiMBA, GAMBA non-linear factoring, D-810 temp-chain folding, `KnownBits`/`Tnum × Interval × Congruence`, `egglog`, backward-bounded `oxiz` SMT |
| **CFG Unflattening & Structuring** | **Strong** — `cfg_dom` + `cfg_unflatten` (stateful + exception CFF, 64-path bisimulation) | Multi-exit loops, `default:`/`for(;;)`, Ramsey "Beyond Relooper", Janssen–Corporaal node splitting, $k$-switch AI CFF, SAILR cleanup |
| **VM Devirtualization** | **Entry-Level** — syntactic AST matcher for clean local stack/reg VMs (`vm.rs`, no loops) | Backward handler slicing, Pushan VPC-sensitive 1st Futamura projection, `sp`-indexed/indirect-dispatch VMs, JS interop opcodes, bytecode CFG lifting |
| **Unbundling & Decompilation** | **Basic–Moderate** — unminified Webpack/Browserify/esbuild `__commonJS` | Minified Webpack 4/5 structural bootstrap + `un-esm`, Rollup/Vite SCC, Turbopack, Metro, Bun SFE, GTM, full transpiler reversal (`un-async-await`, `un-jsx`, `un-es6-class`, `un-optional-chaining`) |
| **Malware, Extensions & Hybrids** | **Moderate–Strong** — MV2/MV3 multi-world, WASM→WAT, BiDi/UTS #39 identifiers | DNR header audit, HTML `<script>`/`offscreen`/`sandbox` bridges, non-JS assets (GhostPoster PNG), GlassWorm Variation Selectors, WebRTC/canvas-LSB, polyglots, `wasmi` WASM decryption |
| **Core Engine & Verification** | **Solid but Bottlenecked** — text-span `Edit` + `verify.rs` rollback | Replace text-splicing with `oxc_traverse` + selective SSA `JSIR`; wire dormant `oxc_cfg` & `verify::host_sinks` (SHEFD); per-pass bisection; TurboTV/Alive2 rule checks |

---

## 3. Master Document Index

| Document | Focus | Key Takeaways |
|---|---|---|
| [`01-baseline-and-gap-audit.md`](./01-baseline-and-gap-audit.md) | Codebase & Neon Audit | Exact inventory of N0–N8 shipped passes, line-level limits across `edits.rs`/`eval/`/`calls/`/`passes/`/`extract/`/`verify.rs`, and scaling bottlenecks |
| [`02-academic-formal-methods.md`](./02-academic-formal-methods.md) | Formal PL & Security Papers (2018–2026) | TAJS/SAFE/JSAI/Mopsa, SiMBA/GAMBA/`egglog`/ProMBA/`tnum`, Baek & Lee TSE '26 CFF, SAILR, Beyond Relooper, Pushan/VMSpec/Syntia/Xyntia, Alive2/TurboTV, JsDeObsBench |
| [`03-commercial-antibot-and-obfuscators.md`](./03-commercial-antibot-and-obfuscators.md) | Commercial Anti-Bot & Obfuscators | Akamai, PerimeterX, Cloudflare Turnstile, Kasada, DataDome, Shape/F5, Castle, JScrambler, JSDefender, `js-confuser` v2, Hermes/V8/WASM + target-agnostic countermeasure matrix |
| [`04-oss-deobfuscators-and-unbundlers.md`](./04-oss-deobfuscators-and-unbundlers.md) | OSS Tools, Unbundlers & Binary IR | `webcrack`, `REstringer`, `synchrony`, `JStillery`, `oxc_ecmascript`/`oxc_minifier`, `wakaru` unbundling & transpiler reversal, `D-810`, Binary Ninja MLIL, `wasm-decompile`, `Triton` |
| [`05-malware-extensions-and-polyglots.md`](./05-malware-extensions-and-polyglots.md) | Threat Intel & Adversarial Payloads | ShadyPanda/Cyberhaven/GhostPoster MV3 extensions, Sansec SVG/WebRTC/canvas-LSB Magecart, GlassWorm Unicode Variation Selectors, `Proxy`/`with`/coercion, polyglots, GlassWASM |
| [`06-rust-engine-ir-and-sandbox.md`](./06-rust-engine-ir-and-sandbox.md) | Next-Gen Rust Stack & Sandboxes | `oxc_cfg`/`oxc_traverse`/`oxc_ecmascript`, 2-tier AST+JSIR design, `egglog`/`ascent`/`cranelift-isle`, `oxiz`/`varisat`/`bitwuzla`, `wasmparser`/`wasmi`, `boa_engine` vs `rquickjs` |
| [`07-algorithm-blueprints.md`](./07-algorithm-blueprints.md) | 8 Implementation Blueprints | Concrete Rust data structures, pipeline stages, algorithms, complexity bounds, and invariants for every major subsystem upgrade |
| [`08-post-n8-roadmap-and-benchmarks.md`](./08-post-n8-roadmap-and-benchmarks.md) | Phases N9–N14 & Eval Harness | Sequenced drop-in wins (N9–N10) vs foundational engine leaps (N11–N14), risk register, kill criteria, and CI benchmark suite |
| [`09-sources.md`](./09-sources.md) | Auditable Bibliography | Canonical links and references across papers, OSS repos, commercial teardowns, threat reports, and Rust crates |

---

## 4. Top 15 Highest-ROI Post-N8 Upgrades

| Rank | Upgrade | Tier | Target Area | Primary Impact |
|---:|---|---|---|---|
| **1** | **Structural Webpack 4/5 (minified + sparse array + runtime `.d`/`.r`/`.n`/`.t`/`.e` → `un-esm`)** | Drop-in | `extract/bundle.rs` | Unlocks real-world minified Webpack production bundles currently missed by `factory_params` |
| **2** | **Ramsey "Beyond Relooper" + Janssen–Corporaal Node Splitting + SAILR Cleanup** | Core / Drop-in | `passes/cfg_unflatten.rs` | Structures 100% of reducible & irreducible CFGs (multi-exit loops, `default:`, `for(;;)`) |
| **3** | **4-Var Fast Möbius SiMBA + GAMBA Decomposition + D-810 Temp-Chain Folding** | Drop-in | `passes/mba.rs` | Crushes 3–4 var linear & polynomial MBA in microseconds before hitting e-graph caps |
| **4** | **Pushan VPC-Sensitive 1st Futamura Projection + Backward Handler Slicing + Bytecode CFG** | Core | `passes/vm.rs` | Transforms `vm.rs` from rigid loop-less AST templates into a general static JS VM lifter |
| **5** | **Transpiler-Reversal Suite (`un-async-await`, `un-jsx`, `un-es6-class`, `un-optional-chaining`)** | Drop-in | `passes/untranspile/` | Restores readable ES2022/React source from Babel/SWC/TS production bundles |
| **6** | **Adopt `oxc_ecmascript` + `oxc_traverse` Mutable AST + Selective Per-Function SSA `JSIR`** | Foundation | `transform/`, `analysis/ssa.rs` | Eliminates repeated whole-file re-parsing and text-span collision limits |
| **7** | **Baek & Lee $k$-Switch Context-Sensitive AI CFF + Exception CFG Edges** | Core | `passes/cfg_unflatten.rs` | Resolves computed/XORed state transitions, nested CFF, and `try/throw/catch` dispatchers |
| **8** | **Zero-Dep `JsType × Tnum × Interval × Congruence × StringDomain` + Backward-Bounded `oxiz` SMT** | Core | `analysis/domain.rs` | Discharges 90%+ of opaque predicates in O(N) + solves hard surviving predicates statically |
| **9** | **Hybrid `Value::Unknown(SymbolicHint)` Partial Eval + Spec-Compliant `eval::Machine`** | Core / Drop-in | `eval/` | Fixes `BTreeMap` key-order & `Allocator` leak; adds `Reflect`, `with`, getters, `Symbol.toPrimitive`, `crypto.subtle` |
| **10** | **GlassWorm Variation-Selector Stego + `unicode_names` Expansion** | Drop-in | `passes/unicode_*.rs` | Detects/decodes invisible Unicode stego inside strings, templates, and comments |
| **11** | **MV3 Extension DNR Header Audit + HTML `<script>`/`offscreen`/`sandbox` + Non-JS Asset Scanner** | Drop-in | `extract/webext.rs` | Closes ShadyPanda, Cyberhaven, GhostPoster, and `sandbox.html` `eval` evasion vectors |
| **12** | **Modern Bundlers: Rollup/Vite SCC, Turbopack, Minified esbuild, Metro, Bun SFE, GTM** | Drop-in | `extract/` | Matches `wakaru` breadth across modern frontend and native-packed JS ecosystems |
| **13** | **WASM Dynamic Byte Extraction + `call_indirect` Fingerprinting + Fuel-Metered `wasmi` Decryption** | Core / Opt-in | `extract/wasm.rs` | Cracks GlassWASM (ChaCha20), Wobfuscator, and WASM anti-bot string tables safely |
| **14** | **Wire Dormant `verify::host_sinks` (SHEFD) + Per-Scope `ScopeFlags::direct_eval()` + `egglog`** | Foundation | `verify.rs`, `passes/mba_egraph.rs` | Activates provenance-aware sink verification and stops substring false-positives disabling passes |
| **15** | **Opt-In Pure-Rust Sandbox / Concolic Tier (`boa_engine` + `FixedClock`, optional `rquickjs`)** | Opt-in | `crates/deobfuscate` feature | Captures runtime-encrypted stages (`RGF`, VM bootloaders) + differential rollback verification |
