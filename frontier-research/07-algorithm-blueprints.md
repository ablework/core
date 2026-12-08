# 07 — Implementation-Ready Rust Algorithm Blueprints

Each blueprint below specifies concrete data structures, module placement inside `crates/deobfuscate`, algorithm steps, complexity bounds, and static soundness invariants.

---

## Blueprint A — Selective Per-Function `JSIR` (CFG + Braun SSA) & $k$-Switch AI CFF Unflattening

**Target Modules:** `src/analysis/ssa.rs` (new), `src/passes/cfg_unflatten.rs`, `src/passes/propagate.rs`, `src/passes/dead.rs`  
**Tier:** `[Static Core]`

1. **Selective Lifting Trigger:** Lift a function only when syntactic heuristics flag obfuscation (`switch` inside `while`/`for`/`try`, high bitwise-op ratio, multiple opaque branches, or bytecode VM loop). Keep clean functions untouched in `oxc_ast`.
2. **Compact `JSIR` Representation:**
   ```rust
   struct IrFunc {
       blocks: Vec<BasicBlock>,          // BlockId(u32)
       preds: Vec<SmallVec<[BlockId; 2]>>,
       phis: Vec<PhiNode>,               // (var_sym, dst_val, Vec<(BlockId, ValueId)>)
       insts: Vec<IrInst>,               // ValueId(u32) -> Const | BinOp | UnOp | LoadProp | Call | Effect | ...
       term: Vec<Terminator>,            // Jump | Branch(cond, t, f) | Switch(scrut, arms, default) | Return | Throw
       exc_edges: Vec<(BlockId, BlockId, ValueId)>, // try -> catch(err_val)
   }
   ```
   Use **Braun et al. (2013)** single-pass SSA construction (`readVariable` / `writeVariable` / `sealBlock`) over `oxc_semantic::ControlFlowGraph` (`cfg()` already enabled in `Cargo.toml:55`) + `SymbolId` capture filtering (only non-closure-captured locals enter SSA; captured locals stay explicit `LoadLocal`/`StoreLocal` slots).
3. **$k$-Switch Context-Sensitive AI CFF Unflattening (Baek & Lee, IEEE TSE 2026):**
   - Identify candidate dispatcher headers (loop headers dominated by an outer init or containing a `Switch` / `try-catch` dispatch).
   - Run worklist abstract interpretation over `(BlockId, StateCtx)` where `StateCtx` tracks the abstract lattice values (`ConstSet` / `Tnum × Interval`) of the dispatcher state variable(s) up to bounded split depth $k \le 2$ (per-state node cap `MAX_SPLIT_NODES = 1024`).
   - Resolve `(block_i, state_ctx) -> block_j` directly into concrete `Jump`/`Branch` edges—handling XOR/arithmetic state updates (`state ^= 0x3a`), `default:` arms, `for(;;)` loops, nested CFF, and `throw nextState` exception CFF uniformly via `exc_edges`.
   - Run **Wegman–Zadeck SCCP** + **Aggressive DCE** on the reconstructed `JSIR` to strip dead state variables.

---

## Blueprint B — Ramsey "Beyond Relooper" + Node Splitting + SAILR Structuring

**Target Modules:** `src/passes/cfg_dom.rs`, `src/passes/cfg_unflatten.rs`, `src/format/deminify.rs`  
**Tier:** `[Static Core]`

1. **Janssen–Corporaal Controlled Node Splitting:** Run Tarjan SCC over `IrFunc`. If any SCC has $\ge 2$ entry nodes from outside the SCC (irreducible cycle), clone the minimum-instruction-count entry header and update edges until 100% reducible (bounded by `MAX_SPLIT_FACTOR = 2x`).
2. **Ramsey Recursive Structuring (ICFP 2022):** Using `cfg_dom::DomTree` + RPO order:
   - Classify **loop headers** (targets of back-edges where `header dom tail`) and **merge nodes** ($\ge 2$ forward in-edges).
   - Define `do_tree(node, active_labels)`:
     - Collect immediately dominated merge children of `node`, sorted in reverse RPO `[m_1, ..., m_k]`.
     - Wrap emission in nested `StructuredNode::LabeledBlock(L_mi, ...)` followed by `do_tree(m_i)`.
     - If `node` is a loop header, wrap body in `StructuredNode::LabeledLoop(L_node, ...)`.
     - Emit `node`'s statements and terminator: for any outgoing target `t`, emit `do_tree(t)` if `node` immediately dominates `t` and `t` is not a merge node; emit `continue L_t` if `t` is an enclosing loop header; emit `break L_t` if `t` is an enclosing merge label.
3. **SAILR Post-Structuring Cleanups:** Remove unused labels; rewrite `while (true) { if (!c) break; body; }` → `while (c) { body; }`; rewrite `while (true) { body; if (!c) break; }` → `do { body; } while (c);`; strip redundant trailing `continue`/`break L`; invert guard clauses.
4. **Lockstep Bisimulation Verification:** Verify every original CFG edge $(b_1 \to b_2)$ matches the structured IR's control transfer under the simulation relation `(obf_block, state_ctx) -> structured_block`, then emit AST nodes cleanly via `AstBuilder`.

---

## Blueprint C — Trace-Free Static JS VM Devirtualizer (Pushan + VMSpec + Triton Slicing)

**Target Modules:** `src/passes/vm.rs`, `src/passes/cps_vm.rs` (new for curried thunks)  
**Tier:** `[Static Core]`

1. **Structural VM Loop Detection (`VMHunt`-style):** Detect loops containing a `switch` OR indirect function-array call (`handlers[code[pc++]]()`) paired with an immutable bytecode array/string/typed-array `code`, a monotonic/indexed cursor `pc`, and operand storage (`stack`/`regs` + optional `sp`).
2. **Boot-Time Bytecode Decryption:** Run `eval::Machine` on the pre-loop initializer slice (e.g., Base64/XOR/pako decryption of `code` and `consts`) to obtain concrete `Vec<JsConst>`.
3. **Two-Speed Lifting Strategy:**
   - **Fast Path (`VMSpec`):** If handlers are clean 1-to-1 per-opcode functions/cases, compute each handler's backward slice from VM state writes (`stack`, `regs`, `pc`, `return`), symbolically evaluate once to produce `Opcode -> Vec<IrInst>`, and decode `code` in $O(|B|)$.
   - **General Path (`Pushan` 1st Futamura Projection, `arXiv:2603.18355`):** When handlers are composite, key-dependent, or MBA-obfuscated:
     - Specialize the interpreter loop over concrete `(pc, virtual_call_depth)` worklist states (`MAX_VM_STATES = 4096`) while keeping user data/DOM/runtime values as symbolic `JSIR` values.
     - On each `pc`: symbolically execute the sliced handler body (substituting constant `code[pc + k]` reads, simplifying handler MBA with SiMBA, and emitting `IrInst`s for JS interop ops: `GetProp`, `SetProp`, `Call`, `Construct`, `LoadGlobal`, `Throw`).
     - On conditional branch opcodes (`JZ`/`JNZ`), emit a `JSIR` `Branch` and enqueue **both** target `pc`s without calling an SMT solver.
4. **Virtual Stack/Register `mem2reg` + Structuring:** Promote `stack[0..sp]` and `regs[0..R]` slots to SSA values, run SCCP + DCE (eliminating `pc`, `sp`, `op` completely) + `wasm-decompile`-style expression inlining + **Blueprint B** structuring.
5. **Curried-Thunk / CPS Defunctionalization (`reese84`-style):** Separately detect chained single-arg closure thunks (`op(a)(b)(k)`) and beta-reduce tail continuations back into straight-line `JSIR` instructions.

---

## Blueprint D — Unified MBA & Opaque-Predicate Pipeline

**Target Modules:** `src/passes/mba.rs`, `src/passes/mba_egraph.rs`, `src/analysis/domain.rs` (new)  
**Tier:** `[Static Core]`

1. **D-810 Temp-Chain Folding:** Within each basic block, inline single-use Int32 temporaries (`var t1 = a ^ b; var t2 = a & b; t1 + 2 * t2`) before MBA analysis.
2. **4-Var Fast Möbius SiMBA (`O(t · 2^t)`):**
   - For any Int32-proven subtree over $t \in [1..4]$ variables, evaluate on $\{0, -1\}^t$ (16 points max).
   - Compute exact conjunction-basis coefficients via $t$-stage in-place Möbius transform (32 `wrapping_sub` ops for $t=4$).
   - Reconstruct minimal bitwise form (`^`, `|`, `&`, `~`, `+`, `-`, `*`) and verify with 16+ corner-case + randomized Int32 witnesses.
3. **GAMBA Polynomial Decomposition + `egglog`/`egg`:** For non-linear MBAs (`x * y`, `Math.imul`, shifts), abstract non-linear leaves into pseudo-variables, simplify outer linear MBA via SiMBA, solve modular affine inverses over $\mathbb{Z}/2^{32}\mathbb{Z}$, and run bounded `egglog`/`egg` equality saturation (adding `Shl`/`Shr`/`Ushr` and `SiMBA` oracle unions per ProMBA).
4. **Fast Reduced-Product Abstract Domain (`JsTypeBitset × Tnum × Interval × Congruence`):** Run $O(N)$ over `JSIR` to prove bitmask/parity/range/type predicates (`typeof (x + "") === "string"`, `(x * (x + 1)) % 2 === 0`, `((x << 2) & 3) === 0`) without SMT.
5. **Backward-Bounded `oxiz` SMT Fallback:** For surviving suspicious branch conditions, extract a $k \le 25$-instruction backward SSA slice in `JSIR`, translate `Int32` ops to `QF_BV(32)`, and query `oxiz` (`smt-pure`, optional `bitwuzla`) with a 20 ms per-branch timeout for $\text{UNSAT}(\Phi \land P)$ or $\text{UNSAT}(\Phi \land \neg P)$.

---

## Blueprint E — Partial Evaluation (`Value::Unknown`) & Spec-Compliant `eval::Machine`

**Target Modules:** `src/eval/` (`mod.rs`, `exec.rs`, `expr.rs`, `builtins.rs`, `methods.rs`, `convert.rs`, `prelude.rs`), `src/passes/with_desugar.rs` (new)  
**Tier:** `[Static Core]`

1. **Structural Fixes:**
   - Replace `BTreeMap<String, Value>` in `Machine::objects` with insertion-ordered `IndexMap`/vec-map matching ECMA-262 `OrdinaryOwnPropertyKeys`.
   - Fix `Allocator` leak (`MAX_DYNAMIC_SOURCES = 64`) by evaluating unpacked dynamic sources in a scoped sub-pass / AST arena or releasing via `eval` sink capture directly back to the outer pipeline.
   - Implement real property deletion on `UnaryOperator::Delete`.
2. **Partial Evaluation (`Value::Unknown(SymbolicHint)`):**
   - Add `Value::Unknown { ty: JsTypeBitset, int_range: Option<(i32, i32)>, known_props: IndexMap<String, Value> }` so `["a", unk, "b"][0]`, `({ a: 1, b: unk }).a`, `typeof (unk + "")`, and `fn(0, unk)` partial specialization fold cleanly.
   - Support ordered table initialization writes (`var t = {}; t.k = v;`) in `prelude.rs` and bounded backward slicing for computed-argument decoder calls.
3. **ECMAScript Completeness for Modern Obfuscators & Esolangs:**
   - Language: `with` scope frames (+ static `passes::with_desugar`), `PropDesc::Accessor { get, set }` (`Object.defineProperty` / literal getters), `Proxy` (`apply`, `construct`, `has`, `ownKeys`, `getOwnPropertyDescriptor`), `Reflect.*`, `OrdinaryToPrimitive` (`Symbol.toPrimitive`, `valueOf`, `toString`), `for..in`, labeled `break`/`continue`, `BigInt`, `DataView`/`ArrayBuffer`, `AsyncFunction`/`GeneratorFunction`/dynamic `import("data:...")`.
   - Builtins: `Number.prototype.toString(2..36)`, Annex-B HTML string wrappers (JScrewIt/JSFireTruck), `Buffer.from`/`toString` (GlassWorm), synchronous-mode constant `crypto.subtle.{importKey, decrypt, digest}` (`AES-GCM`/`AES-CBC`/`SHA-256`).

---

## Blueprint F — Production Unbundler & Transpiler-Reversal Engine

**Target Modules:** `src/extract/` (`bundle.rs`, `esm.rs`, `bun.rs`, `gtm.rs`), `src/passes/untranspile/` (new)  
**Tier:** `[Static Core]`

1. **Structural Webpack 4/5 + `un-esm`:** Replace `factory_params` name matching with structural bootstrap `require(id)` detection (supporting minified `(e, t, n)` params and sparse `ArrayExpression` tables), behavioral chunk param-role inference, multi-table extraction (not just single-largest), inline sourcemap propagation for split bundles (`lib.rs:244`), and `__webpack_require__.{d,r,n,o,t,e,g}` → ES `import`/`export` lifting.
2. **Modern Bundlers:** Structural minified esbuild (`__commonJS`/`__esm`/`__export` AST shape), Turbopack (`TURBOPACK.push` + `ctx.{r,s,v,i,n}`), Metro (`__d`), Rollup/Vite scope-hoisted Tarjan SCC + community partitioning, Bun SFE tail-marker (`\n---- Bun! ----\n`) extractor, and GTM (`resource.macros`/`tags`) extractor.
3. **Transpiler-Reversal Suite (`untranspile/`):**
   - `un-async-await`: Lower `regeneratorRuntime` / TS `__awaiter`+`__generator` switch-state machines into `JSIR`, map `yield`/`[4, expr]` + `sent` to `await`, reconstruct `try`/`catch`/`finally` from `trys`/`catch`, and run **Blueprint B** to emit clean `async function`.
   - `un-jsx` (under `ProfileSet::react`), `un-es6-class` (`_inherits`/`_createClass`/`__extends`), `un-optional-chaining`, `un-nullish-coalescing`, `un-spread`/`rest`/`default`/`template-literal`/`enum`.

---

## Blueprint G — Adversarial Malware, Extension, Stego, Polyglot & `wasmi` Hybrid Pipeline

**Target Modules:** `src/passes/unicode_stego.rs`, `src/extract/{webext,html,polyglot,wasm}.rs`  
**Tier:** `[Static Core]` + `[Opt-In wasmi Sandbox]`

1. **Invisible Unicode Stego (`unicode_stego.rs`):** Scan strings, template quasis, and comments for Variation Selectors (`U+FE00..FE0F`, `U+E0100..E01EF`), Unicode Tags (`U+E0000..E007F`), PUA, and ZWSP/Hangul runs ($\ge 8$ chars), emitting decoded previews alongside automatic `Buffer.from` + `eval` unpacking.
2. **Extension Deep Audit (`extract/webext.rs`):** Add `Offscreen`/`UserScripts` worlds, HTML `<script>` extraction, DNR static/dynamic JSON CSP/header-strip auditing, `SandboxEvalBridge` detection, non-JS VFS asset scanning (GhostPoster PNG trailing bytes + EXIF + `_locales/*.json` + `.wasm`), and alias-aware `chrome.*`/`Reflect.get` tracking.
3. **HTML/Stego/Polyglot Carving (`extract/html.rs`, `extract/polyglot.rs`):** Pre-parser magic sniffer for `GIF89a`/JPEG/PDF/HTML polyglots; `<svg onload>`/`<path>`/`<desc>`/`<img onerror>` extraction; static PNG Canvas LSB decoder reusing `extract::inflate`.
4. **WASM Hybrid Analysis & `wasmi` Decryption (`extract/wasm.rs`):** Intercept post-fold `WebAssembly.instantiate` bytes from `eval::Machine`; parse `elem`/`call_indirect`/entropy/toolchain signatures; optionally run pure-Rust `wasmi` (`consume_fuel` + `StoreLimitsBuilder` + zero WASI) on exported init/decryptors (`_initialize`, `decrypt`, `get_str(id)`), diffing linear memory to fold decrypted ChaCha20/AES/XOR strings back into JS.

---

## Blueprint H — Opt-In Pure-Rust Sandboxed Concolic & Trace-Assisted Tier

**Target Modules:** `src/sandbox/` (new, gated behind `--allow-sandbox` & Cargo features `sandbox-boa` / `sandbox-quickjs`)  
**Tier:** `[Opt-In Concolic / Sandbox]`

1. **Zero-Trust Sandbox Setup:** Instantiate `boa_engine` with `FixedClock`, strict `RuntimeLimits`, overridden recording `eval`/`Function` sinks, allocation guards on `repeat`/`Array`/`TypedArray`, and ES `Proxy` DOM/Node stubs recording every external property access (`window`, `navigator`, `document`). (Use `rquickjs` or QuickJS-in-`wasmi` when hard heap byte caps are required.)
2. **Trace-Assisted VM & CFF Lifting:** When static Pushan/$k$-switch hits dynamic keys or opaque hash state transitions, use OXC AST instrumentation to inject lightweight `__trace_pc(pc, op, regs)` / `__trace_branch(block, cond)` hooks, run bounded inputs in the sandbox, build a **MultiSE-style value summary** + concrete CFG skeleton (Mariano et al., OOPSLA '24), and lift the trace slice into `JSIR` for SCCP + DCE + Blueprint B structuring.
3. **Differential Rollback Oracle:** Optionally run original vs. deobfuscated module on AST-constant-seeded inputs in the deterministic sandbox and automatically bisect/roll back any pass that changes `(return_val, exception_tag, hooked_API_trace)`.
