# 01 — Post-N8 Baseline & Architectural Gap Audit (`crates/deobfuscate`)

This audit establishes the exact baseline of `crates/deobfuscate` (~38–41.8k LOC across core modules and tests) and `research/neon/` so every frontier recommendation in this corpus builds cleanly on shipped work without duplicating existing passes.

---

## 1. Already Shipped (Phases N0–N8 & Techniques T1–T6) — Do Not Re-Propose

| Domain | Shipped Modules | Capabilities Already in Production |
|---|---|---|
| **Packers & Smuggling (Tier 1–2)** | `passes/unpack.rs`, `extract/data_uri.rs`, `extract/inflate.rs`, `passes/unicode_names.rs` | Static sink capture (`EvalError::CapturedSource`) for `eval`/`Function` (P.A.C.K.E.R., JSFuck, JJEncode, AAEncode, multi-stage `eval(atob/XOR)`); `js-confuser` RGF `new Function(...)` → `function(...)`; root-scope pure `new Proxy(target, { get })` property-read folding; `data:text/javascript`/`Blob`/Worker extraction; pure-Rust RFC 1951/1950/1952 inflate (4 MiB cap); BiDi/Trojan-Source & UTS #39 confusable normalization on identifiers. |
| **Decoders & Constant Pools (Tier 3–4)** | `calls/` (`folder`, `folder_fold`, `purity`, `purity_set`, `specialize`, `scaffold`, `constants`, `dead_decls`), `passes/const_pool.rs` (2,218 LOC) | Scope-aware duplicate-name resolution; nested-IIFE preludes; `ROTATION_CACHE`; private memo tables; path-sensitive branch selection; bounded recursive path purity (depth 4); temporal trial privacy; closed-world dispatcher arm pruning (`passes/dispatch.rs`); dense opcode tables; `pako.inflate`/`atob`/typed-array resident string pools; hoisted single-write bindings; `for (arr[0]=fn0; end!==s;) s=arr[s]()` init loops; 1-shot 0-arg init calls. |
| **Inlining, Unmasking & Anti-Debug** | `passes/inline.rs` (856 LOC), `passes/unmask.rs`, `passes/wrappers.rs`, `passes/antidebug.rs` (1,545 LOC), `passes/analysis_simplify.rs` | `GlobalLookup`, `SwitchExpr` (`js-confuser` `calculator`), `SimpleExpr` local wrappers, indirect `.call.call(...)` unwrapping; `js-confuser` `variableMasking` (rest-param slots) & `stack` (local array slots); object-property operator wrappers; `javascript-obfuscator` anti-debug/self-defending neutralization; opt-in `--analysis-simplify` canary stripping. |
| **CFG & MBA Math (Tier 5: T1, T3, T5)** | `passes/mba.rs` (878 LOC), `passes/mba_egraph.rs` (1,062 LOC), `passes/unflatten.rs`, `passes/cfg_dom.rs`, `passes/cfg_unflatten.rs` (1,157 LOC) | 1–2 var SiMBA truth-table projection + 4-domain opaque predicate prover + pure-Rust `egg`-style e-graph (`MAX_ECLASSES=512`, `MAX_ITERS=6`, `MAX_VARS=4`, 16-vector Int32 TV); linear array dispatchers (`split("\|")`) + Cooper–Harvey–Kennedy `DomTree`/`PostDomTree` stateful & exception-driven (`try/switch/catch`) CFF recovery with 6-decision/64-step symbolic bisimulation check. |
| **VMs & WASM (Tier 6)** | `passes/vm.rs` (1,097 LOC), `extract/wasm.rs` (584 LOC) | AST-pattern-based stack-VM (`VmOp`) and register-file VM (`RegVmOp`) lifters; static literal Base64/byte-array `.wasm` parser + WAT disassembler. |
| **Bundlers, Extensions & Formatting (Tier 7: T2, T4)** | `extract/{bundle,chunk,sourcemap,zip,webext}.rs`, `format/{deminify,rename,pretty,doc,post_codegen,audit}.rs`, `profiles/` | Unminified Webpack/Browserify/esbuild `__commonJS` & `.push([[id], {...}])` chunk splitting; Source Map v3 Base64-VLQ decoder; CRX2/CRX3/ZIP/XPI MV2/MV3 multi-world extension driver; Terser/SWC/esbuild idiom deminification; deterministic `SymbolId` renaming; `oxc_codegen` + Wadler–Lindig `Doc` formatting; decoupled `ecmascript`/`web`/`react`/`webext`/`telemetry`/`obfuscators` profiles. |
| **Verification & Parallelism** | `verify.rs` (429 LOC), `lib.rs` (863 LOC), `transform/mod.rs` (590 LOC) | `rayon` per-module parallelism; `analysis/path.rs` `push_bindings_scope`; `calls/` scan caches; transactional `verify::snapshot` rollback on parse/unresolved/import/export/shorthand regressions with bidirectional `SpanMap` provenance. |

---

## 2. Exact Architectural Limits by Subsystem

### 2.1 Unused `oxc_semantic` CFG & Text-Splice Architecture (`Cargo.toml`, `edits.rs`)
- **Dormant `oxc_cfg`:** `Cargo.toml:55` enables `oxc_semantic = { version = "0.158.0", features = ["cfg"] }`, yet `.with_cfg(true)` / `.cfg()` is **never called** anywhere in `crates/deobfuscate` or `crates/syntax`. Dominance/CFG construction in `passes/cfg_dom.rs` is hand-rolled solely for `switch (state)` dispatchers, leaving general intraprocedural CFG/dataflow (reaching definitions, SSA, def-use across branches/loops) unbuilt.
- **Text-Splice `Edit` Ceiling (`edits.rs`, 348 LOC):** Every pass emits byte-span text replacements normalized with outermost-wins + `EditReason::SlicePreserving` deferral:
  1. Passes cannot compose within one round—an edit in pass A forces a full string splice, re-parse, and re-semantic before pass B observes it, and `merge_spans`/`overlaps_any` causes later passes to skip overlapping subtrees.
  2. `EditReason` has only 4 variants (`Rewrite`, `SlicePreserving`, `DeadOpaqueBranch`, `StringScaffold`), lacking `UnreachableDead`, `AntiDebug`, or `CffScaffold` needed for provenance-aware host-sink auditing.

### 2.2 `eval/` Bounded Interpreter Limits (`mod.rs`, `exec.rs`, `expr.rs`, `prelude.rs`, `builtins.rs`, `methods.rs`)
- **Non-spec property key ordering (`eval/mod.rs:339`):** `objects: Vec<BTreeMap<String, Value>>` sorts keys lexicographically rather than ECMAScript `OrdinaryOwnPropertyKeys` insertion order (integer indices ascending, then string keys in insertion order), breaking order-sensitive `Object.keys`/`Object.values`/`JSON.stringify` obfuscator decoders.
- **Missing language features (`exec.rs`, `expr.rs`):** No `for..in`, `for await..of`, labeled `break`/`continue` (`exec.rs:177-185`), destructuring declarations/assignments/catch params (`exec.rs:212,263,291`), `class`/`super`/`this` binding/`new` on user functions (`expr.rs:51`), `async`/`await`, generators/`yield`, `BigInt`, `Symbol`, `ChainExpression` (`?.`), getters/setters (`expr.rs:106`), `instanceof` (`expr.rs:423`), `with` statement scoping, or real `delete` mutation (`expr.rs:261` returns `true` without deleting the property).
- **Missing builtins (`builtins.rs`, `methods.rs`):** No `DataView` (used by real-world dispatchers like `cv0`), `ArrayBuffer`, `Float32/64Array`, `Int8/16Array`, `Map`, `Set`, `WeakMap`, `Date`, `Promise`, `Reflect.*`, `Object.defineProperty`/`getOwnPropertyDescriptor`/`assign`/`freeze`/`create`, `Number.prototype.toString(radix)`, Annex-B HTML string wrappers (`italics`/`link`), `crypto.subtle`, or Node `Buffer`. `RegExp` uses Rust `regex` (`methods.rs:702`), lacking JS lookarounds and backreferences. `Proxy` models only the `get` trap (`builtins.rs:347`).
- **Allocator leak & dynamic cap (`builtins.rs:9-11`):** Dynamic `Function`/`eval` compilation leaks `oxc_allocator::Allocator` instances to satisfy AST `'a` lifetimes and hard-caps at `MAX_DYNAMIC_SOURCES = 64`.
- **Prelude table population (`prelude.rs`):** Executes top-level/nested-IIFE declarations, 0-arg declared init calls, and simple `name = prelude_value` writes, but **skips ordered member-population writes** (`var t = {}; t.k = v;`) outside `const_pool.rs`.

### 2.3 `calls/` Purity & Specialization Limits (`purity.rs`, `specialize.rs`, `folder_fold.rs`)
- **String-name tracking (`purity.rs:324-354`):** Tracks `locals`/`mutable`/`caches`/`references` by `String` spelling instead of `oxc_semantic::SymbolId`, rejecting destructuring params/decls (`bad = true`, lines 241, 262, 275), rest params in memos (`line 575`), nested functions outside memo/higher-order callbacks (`line 614`), `this`, `throw`, `delete`, and member-object mutations (`line 680`).
- **Specialization guards (`specialize.rs`):** Rejects rest/default params (`lines 43, 51`), arms referencing body locals (`line 38`), `this`/`arguments`/closures/shorthand `{ param }`/destructuring/param-writes (`lines 410-488`), and effectful arms with reordered or branched arguments (`lines 232-316`).
- **Indirect/computed call gaps (`research/22-deobfuscation-challenge-findings.md §3.4`):** Weak on non-literal `obj[key](...)`, decoder aliases passed as parameters or returned from functions, method calls with non-trivial `this`, and computed-argument decoder slices.

### 2.4 `passes/` Algorithmic Ceilings (`propagate.rs`, `inline.rs`, `vm.rs`, `cfg_unflatten.rs`, `mba*.rs`, `unpack.rs`)
- **`propagate.rs`:** Statement-list local only; aborts on any escaping object alias, key written twice (`keys.get == Some(&1)`), spreads/computed/method properties (`lines 134-138`), or mutated arrays (`lines 411-443`).
- **`inline.rs`:** Strictly 1-statement `FunctionDeclaration` bodies only (`line 390`); `SimpleExpr` requires `depth > 0` (skipping top-level helpers, `line 407`), exact 1-to-1 in-order parameter usage (`line 489`), and $\le 10$ ops; `SwitchExpr` requires 1-statement `return` cases with $\le 6$ ops and no duplicate param use (`lines 427, 457, 590`).
- **`vm.rs` (major gap):**
  - Rigid syntactic AST pattern matching only (`classify_handler`, `classify_reg_handler`); breaks on MBA-cloaked handlers, `stack[--sp]`/`sp++` explicit-SP indexing, function-table dispatch (`ops[code[ip++]]()`), or reordered statements.
  - **Zero loop support:** `!visited.insert(ip)` (`line 984`) aborts on any backward jump.
  - **No JS interop opcodes:** No `GetProp`, `SetProp`, `Call`, `Construct`, `LoadGlobal`, `StoreLocal`, `TryCatch`, or separate constant pool `K[idx]`.
  - **No boot-time bytecode decryption or SSA/Stackifier lifting:** Requires a plaintext literal `var code = [...]` array in the same block (`line 151`).
- **`cfg_unflatten.rs`:** Requires adjacent `let state = init; while (...) { switch (state) ... }` (`lines 85-87`), literal `Int`/`Str` state keys (no computed/XORed state transitions), no `default:` case (`line 145`), and **single-exit natural loops only** (`exits.len() <= 1`, `line 959`)—lacking Ramsey's labeled `block`/`loop` structuring and irreducible node splitting.
- **`mba.rs` / `mba_egraph.rs`:** Truth-table SiMBA stops at 2 variables; e-graph caps at `MAX_VARS = 4`, `MAX_ECLASSES = 512`, `MAX_ITERS = 6`, omits `Shl`/`Shr`/`Ushr` from `ENode` (`mba_egraph.rs:27-38`), and has no cross-statement temp-chain reconstruction or range propagation.
- **`unpack.rs`:** `fold_proxy_reads` only handles root-scope `const`/`let` `new Proxy(literalObj, literalHandler)` (`lines 58, 79, 123`).

### 2.5 `extract/` & `format/` Limits (`bundle.rs`, `wasm.rs`, `webext.rs`, `rename.rs`, `post_codegen.rs`)
- **`bundle.rs` (lines 200–662):**
  - Recognizes only 3 unminified factory shapes (Webpack `(module, exports, require)`, Browserify `(require, module, exports)`, esbuild `__commonJS`) + `.push([[chunkIds], { ... }])` chunks.
  - Misses minified Webpack 4/5 (`(e, t, n)`), sparse-array module tables, Rollup/Vite scope-hoisted ESM, Turbopack, minified esbuild (`__esm`/`__export`), Parcel, Metro, Bun SFE, and GTM.
  - Picks only the **single largest** candidate/chunk table (`lines 256-261`), silently dropping secondary tables in multi-chunk files.
  - `lib.rs:244`: Inline Source Map VLQ restoration is passed only for `Format::SingleFile`, **disabled (`None`) for split bundles**.
- **`wasm.rs`:** Literal Base64/byte-array scanning + basic WAT only; misses runtime-decrypted `WebAssembly.instantiate` blobs, `elem`/`call_indirect` VM tables, toolchain detection, and sandboxed decryption.
- **`webext.rs`:** Ignores non-JS assets (`_locales`, PNGs, standalone `.wasm`, HTML inline `<script>`s), DNR JSON CSP/header stripping, `Offscreen`/`UserScripts` worlds, and `SandboxEvalBridge` edges.
- **`rename.rs`:** Whole-file bailout if `observes_bindings(unit.source)` (`eval(`/`with(` anywhere, even in strings/comments, `line 43`); skips non-exported root symbols (`line 155`).
- **`post_codegen.rs`:** Wraps only 5 single-line constructs via text edits after `oxc_codegen`.

### 2.6 `verify.rs` (429 LOC) & Dead Verification Hooks
- **SHEFD (`host_sinks`) is un-wired:** `Snapshot` collects `host_sinks` (`verify.rs:42, 307-328`) and `compare_snapshots_with` accepts `check_host_sinks: bool`, **but no caller in `transform/mod.rs` ever passes `true`**. Provenance-aware `RemovalReason` accounting is absent.
- **Coarse checks & no pass bisection:** Checks parse, unresolved IDs, import/export sets, and shorthand keys, but not semantic values or side-effect ordering; when `run_rounds` rolls back (`transform/mod.rs:427-439`), it discards the entire dirty suffix across all ~18 passes rather than bisecting the offending pass.

---

## 3. Unfinished / Deferred Items from `research/neon/` & Challenge Findings

1. **From `research/neon/deobfuscator/05-frontier-ideas.md` (Wave 3 — Unbuilt):**
   - Curried-thunk & CPS functional VMs (*reese84*-style closure-saturation / defunctionalization).
   - Next-gen register & encrypted-bytecode VMs (`obfuscator.io` v5, `js-confuser` v2 High): boot-time bytecode decryption + symbolic handler evaluator + Mini-SSA IR + Beyond-Relooper Stackifier + JS interop opcodes.
   - `Promise`/`async`/microtask-queue CFF flattening.
   - Full `Proxy`/`Reflect` & `with (proxy)` scope hijacking.
   - Norman Ramsey's "Beyond Relooper" (ICFP 2022) shared between `cfg_unflatten.rs` and `vm.rs`.
   - Insertion-ordered `Machine::objects` (still `BTreeMap`).
2. **From `research/neon/equivalence/03-architecture-and-roadmap.md` (Phases V2–V4 — Partial/Open):**
   - Wire provenance-aware SHEFD (`check_host_sinks = true` + `EditReason`-justified drops) into `transform::run_rounds`.
   - Extend trace/bisimulation TV to `unflatten.rs` and add static call-graph sink monotonicity checks.
   - Coverage-guided & AST-constant-seeded export fuzzing in `tools/diff-trace.mjs`.
3. **From `research/22-deobfuscation-challenge-findings.md` (§5 — Open):**
   - Computed-argument decoder slicing (bounded backward slice when decoder args are computed locally).
   - Ordered table initialization writes (`var t = {}; t.k = v;`) in `eval/prelude.rs`.
   - Reversible naming overlay artifact & indexed inspection CLI (currently emits 2.9 MB flat JSON for a 706 KB bundle).

---

## 4. Performance & Scaling Friction Points

1. **2× Whole-File Parse + Semantic per Round (`transform/mod.rs`):** Up to 24 `run_rounds` + 4×4 `dispatch` + 16 `deminify` + `rename` + `pretty` + `post_codegen` each re-parse and run `oxc_semantic`, plus `verify::snapshot(&next)` parses/analyzes *again* every round.
2. **3× Redundant `Machine::new()` + `run_prelude()` per Round:** `calls::fold`, `passes::const_pool`, and `passes::unpack::fold_proxy_reads` each construct independent `Machine` instances and re-evaluate preludes per round; single-module large bundles (~700 KB) receive zero speedup from `rayon` per-module parallelism (`lib.rs:278`).
3. **Quadratic / Uncached Scans:**
   - `passes/cfg_unflatten.rs:182-187`: `all_refs_inside()` traverses the entire `unit.program` AST per candidate loop instead of checking `unit.semantic.symbol_references(sym)` in $O(\text{refs})$.
   - `analysis/path.rs:307`: `selection_safe()` does uncached AST walks on non-leaf expressions.
4. **Coarse Whole-File Substring Disablers (`util::observes_bindings`):** Checking `source.contains("eval(") || source.contains("with(")` disables `const_pool.rs`, `format/rename.rs`, and parts of `calls/` across the **entire file** even when `eval(` appears inside a string literal, comment, or single unrelated function—ignoring `oxc_semantic`'s per-scope `ScopeFlags::direct_eval()` / `with` flags.
