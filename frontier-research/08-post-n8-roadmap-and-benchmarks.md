# 08 — Post-N8 Roadmap (Phases N9–N14), Risk Register & Benchmark Harness

This roadmap sequences the blueprints from [`07-algorithm-blueprints.md`](./07-algorithm-blueprints.md) into **immediate drop-in wins (N9–N10)** compatible with the current pipeline and **foundational engine upgrades (N11–N14)** that move `crates/deobfuscate` past every open-source frontier baseline.

---

## 1. Sequenced Roadmap (Phases N9–N14)

### Phase N9 — Immediate Architectural Fixes, Soundness Wiring & Drop-In Quick Wins (No IR Rewrite)
*Goal: Eliminate known bugs, quadratic scans, and dead verification hooks in the current pipeline.*
- **Verification & Provenance (`verify.rs`, `edits.rs`, `transform/mod.rs`):**
  - Wire dormant `verify::host_sinks` (SHEFD) into `transform::run_rounds` (`check_host_sinks = true`) with expanded `EditReason` variants (`UnreachableDead`, `AntiDebug`, `CffScaffold`).
  - Add per-pass rollback bisection on `run_rounds` failure so a single buggy pass does not discard 17 valid passes.
- **Performance & Scope Fixes:**
  - Replace `util::observes_bindings` raw substring check (`source.contains("eval(")`) with per-scope `oxc_semantic` `ScopeFlags::direct_eval()` / `with` flags so one string literal no longer disables `const_pool`/`rename` file-wide.
  - Replace `cfg_unflatten.rs:182` whole-program `all_refs_inside` walk with $O(\text{refs})$ `semantic.symbol_references(sym)`.
  - Share one `Machine` prelude evaluation per round across `calls::fold`, `const_pool`, and `unpack::fold_proxy_reads`.
- **`eval::Machine` & Drop-In Pass Upgrades:**
  - Switch `Machine::objects` from `BTreeMap` to insertion-ordered `IndexMap`; fix `delete` mutation; remove the 64-source `Allocator` leak cap.
  - Add `webcrack`/`ben-sb` drop-ins: `merge-object-assignments`, `JSON.parse` folding (with `"__proto__"` guard), `yoda`/De Morgan/`boolean-if`/`split-for-loop-vars`, pure parameter-reordering proxies in `wrappers.rs`, `kuizuo`-style frequency-scored decoder fallback, and expanded `antidebug.rs` (`debugger`-timing, `console` getters, `fn.toString()` newline traps, `Error.prepareStackTrace`).
  - Adopt `oxc_ecmascript` (`ConstantEvaluation`, `MayHaveSideEffects`) in `literals.rs` / `purity_expr.rs`.

### Phase N10 — Adversarial Malware/Extensions + Production Unbundlers & Transpiler Reversal
*Goal: Close the `wakaru` unbundling/decompilation gap and 2025–2026 malware/extension evasion vectors.*
- **Adversarial Security Passes (Blueprint G):**
  - `passes/unicode_stego.rs` + `unicode_names.rs` Variation Selectors/Tags/PUA + `Buffer.from`/`toString` in `eval::Machine` (crushes GlassWorm).
  - `extract/webext.rs`: DNR static/dynamic JSON CSP-strip auditor, `Offscreen`/`UserScripts` worlds, HTML `<script>` extraction, `SandboxEvalBridge`, GhostPoster non-JS asset scanner (`PNG`/EXIF/`_locales`/`.wasm`), `chrome.*` alias tracking.
  - `eval/` metaprogramming & esolangs: `Proxy` (`apply`/`has`/`ownKeys`), `Reflect.*`, `with` + `passes/with_desugar.rs`, `Object.defineProperty` getters, `Symbol.toPrimitive`/`valueOf`/`toString`, `AsyncFunction`/`GeneratorFunction`/dynamic `import("data:...")`, `Number.prototype.toString(2..36)`, Annex-B HTML string wrappers, static-key `crypto.subtle`.
  - `extract/html.rs` & `extract/polyglot.rs`: SVG/img stego, static PNG canvas LSB (`extract::inflate`), GIF89a/JPEG/PDF polyglot carver, `analysis::vendor_splice` trojanized-library isolation.
- **Production Unbundlers & Transpilers (Blueprint F):**
  - Structural minified Webpack 4/5 bootstrap + sparse array + behavioral param-role inference + multi-table extraction + inline sourcemap propagation for bundles + `__webpack_require__.{d,r,n,o,t,e}` → `un-esm`.
  - Modern bundlers: minified esbuild (`__commonJS`/`__esm`/`__export`), Turbopack, Metro (`__d`), Rollup/Vite SCC + community splitter, Bun SFE binary extractor, GTM extractor.
  - `passes/untranspile/`: `un-async-await`, `un-jsx` (`react` profile), `un-es6-class`, `un-optional-chaining`, `un-nullish-coalescing`, `un-spread`/`rest`/`default`/`template-literal`.

### Phase N11 — Core Engine Leap: Mutable OXC AST + Selective `JSIR` + `ascent` + Ramsey Structurer
*Goal: Retire the text-splice bottleneck and establish a true compiler/decompiler IR core.*
- Migrate Tier-1 passes from text-span `Edit` patches to `oxc_traverse` + `AstBuilder` in-place AST mutation + `oxc_codegen` (eliminating 2× whole-file re-parsing per round).
- Build **Blueprint A & B**: selective per-function CFG/Braun SSA `JSIR` over `oxc_semantic::ControlFlowGraph`, `ascent` Datalog whole-program points-to/callgraph/purity, Wegman–Zadeck SCCP + DSE, Baek & Lee $k$-switch AI CFF unflattening (with exception CFG edges), Janssen–Corporaal node splitting, **Ramsey "Beyond Relooper"** structurer, SAILR post-structuring cleanups, and Lockstep CFG Bisimulation validation.

### Phase N12 — Frontier Math & Partial Evaluation: SiMBA/GAMBA + `egglog` + Abstract Domains + `oxiz`
*Goal: Crush arbitrary linear/polynomial MBA and complex opaque predicates in pure Rust.*
- Build **Blueprint D**: D-810 single-use temp-chain folding, 4-var Fast Möbius SiMBA ($O(t \cdot 2^t)$), GAMBA non-linear factoring, `egglog` (MIT) joint relational/algebraic saturation (with Cranelift-style acyclic e-graph fast path on large modules), zero-dep `JsTypeBitset × Tnum × Interval × Congruence × StringDomain` reduced product, and backward-bounded `oxiz` SMT (plus opt-in `bitwuzla`/`rsmt2`) for surviving opaque predicates.
- Upgrade `eval::Machine` with **Blueprint E** `Value::Unknown(SymbolicHint)` partial evaluation, ordered prelude table writes, and computed-argument decoder slicing.

### Phase N13 — Trace-Free Static JS VM Devirtualization & WASM Hybrid Evaluation
*Goal: Break the template-bound ceiling of `vm.rs` and unpack encrypted JS+WASM hybrids.*
- Build **Blueprint C**: `VMHunt`-style structural VM detection (`switch` & function-table dispatch, `stack[--sp]`), boot-time bytecode decryption, `Triton`-style backward handler slicing, `VMSpec` fast-path ISA decoding, **Pushan VPC-sensitive 1st Futamura projection** (recovering loops and full virtual CFGs without path SMT!), `stack`/`regs` `mem2reg` + DCE + Ramsey structuring, and curried-thunk CPS defunctionalization.
- Upgrade `extract/wasm.rs` (**Blueprint G**): post-fold `WebAssembly.instantiate` byte capture, `elem`/`call_indirect` VM fingerprinting, compiler ID, `wasm-decompile`-style expression recovery, and opt-in fuel-metered **`wasmi`** linear-memory string decryption.

### Phase N14 — Opt-In Pure-Rust Sandbox / Concolic Tier & Formal Rewrite Verification
*Goal: Handle remaining dynamic/hash-gated protections and formally lock rewrite soundness.*
- Build **Blueprint H** behind `--allow-sandbox` (`sandbox-boa`, optional `sandbox-quickjs` / QuickJS-in-`wasmi`): `FixedClock`, `RuntimeLimits`, recording `eval`/`Function`/`Proxy` stubs, OXC-AST-instrumented VM/CFF traces, MultiSE value summaries + Mariano et al. OOPSLA '24 trace-skeleton synthesis, and differential execution rollback oracle.
- Add CI/test-time **Alive2 / TurboTV-style** SMT verification (`oxiz` / opt-in `bitwuzla`) proving every `egglog`/SiMBA/peephole rewrite rule preserves JS `ToInt32` and IEEE-754 `f64` (`-0.0`, `NaN`, `Infinity`) semantics.

---

## 2. Risk Register & Kill Criteria

| Risk | Likelihood | Impact | Mitigation / Kill Criterion |
|---|---|---|---|
| **Mutable `oxc_traverse` `Scoping` desync** across structural passes | High | High | Rebuild `SemanticBuilder` cleanly at phase boundaries (still 10× faster than string splice + re-parse) and enforce `verify::snapshot` invariants after every major phase. |
| **JavaScript edge-case miscompilation** (`with`, `-0.0`, `NaN`, `valueOf`, `arguments` aliasing, hoisting) | High | Critical | Never lift functions with unresolved `direct_eval`/`with` into SSA `JSIR`; validate every rewrite rule with Alive2/TurboTV corner-case tests + lockstep bisimulation + differential execution on JsDeObsBench. |
| **Combinatorial blowup in $k$-switch AI, `egglog`, or Pushan VPC exploration** | Medium | Medium | Hard per-function budgets (`MAX_SPLIT_NODES=1024`, `MAX_VM_STATES=4096`, `MAX_ECLASSES`, per-query SMT timeout ≤20 ms). **Kill criterion:** if any pass exceeds `GOAL.md`'s time budget (`max(60, 60 * ceil(kb/100))` s) on benchmark fixtures, abort that pass gracefully and fall back cleanly. |
| **`boa_engine` missing heap byte cap in opt-in sandbox** | Medium | High | Patch `String.prototype.repeat`/`Array`/`TypedArray` constructors with max element caps; offer `rquickjs` (`set_memory_limit`) or QuickJS-in-`wasmi` (`StoreLimitsBuilder`) for untrusted hostile inputs. |
| **Pure-Rust `oxiz` (`0.3.x`) solver incompleteness/bugs** | Medium | Medium | Never trust SMT blindly: cross-validate every UNSAT branch decision with 16+ corner-case concrete probes and fuzz-compare against `bitwuzla` in CI. |

---

## 3. Benchmark & Evaluation Harness Design

To measure progress empirically across N9–N14 without overfitting to a single corpus:

1. **External & Academic Corpora:**
   - **JsDeObsBench** (`Ch3nYe/JsDeObsBench`, ACM CCS '25): Sample stratified subsets across all 7 `obfuscator.io` modes + 4,515 malicious scripts; track **Execution Match %** (functional test suites) vs. `webcrack` and `synchrony`.
   - **JSIMPLIFIER Corpus** (NDSS '26): Track unpack rate, complexity reduction, and crash/timeout rate across 20 obfuscation techniques.
   - **SecBench.js** (ICSE '23): Obfuscate vulnerable Node apps, deobfuscate with `crates/deobfuscate`, and verify **Vulnerability Detection Loss (VDL)** recovery + PoC preservation.
   - **Scrambler MBA Suite** (`arXiv:2603.03624`) & **`js-confuser` v2 High / `wakaru` bundler fixtures** (Webpack 4/5 minified, Vite/Rollup, Turbopack, esbuild, Metro, JSX/async).
2. **In-Repo Targets (`GOAL.md`):** Full `twitter/` corpus, `cv0/cv0.js`, `fixtures/deobfuscate/`, and `scales.rs` 50k-line determinism/latency tests.
3. **Standardized Quantitative Gates (computed directly in Rust over `oxc` AST):**
   - **Correctness:** 100% parse rate, 0 newly unresolved symbols, 0 unintended SHEFD sink drops, deterministic byte-identical output, and ≥99% Execution Match on JsDeObsBench executable suites.
   - **Decomplexity:** Halstead Length reduction, Cyclomatic Complexity reduction, AST node count reduction, and identifier readability score.
   - **Latency:** Zero regression on `scale.rs` 50k-line throughput; strict compliance with `GOAL.md` per-file budget.
