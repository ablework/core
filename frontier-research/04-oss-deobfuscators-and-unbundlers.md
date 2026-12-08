# 04 — OSS Deobfuscators, Production Unbundlers & Transferable Binary/IR Techniques

This document inventories concrete passes, AST heuristics, unbundler recognizers, and IR/decompilation algorithms from frontier open-source JS tools (`webcrack`, `REstringer`, `synchrony`, `wakaru`, `oxc_minifier`, `swc`) and binary/WASM decompilers (`D-810`, Binary Ninja, `SAILR`, `wasm-decompile`, `Triton`).

---

## 1. Frontier Open-Source JS Deobfuscators & AST Rewrite Engines

### 1.1 `webcrack` (`j4k0xb/webcrack`)
`webcrack` runs a TypeScript/Babel pipeline (`unpack` → `deobfuscate` → `unminify`) built around declarative `@codemod/matchers` combinators. Four specific techniques are missing from `crates/deobfuscate`:
1. **`merge-object-assignments` (pre-propagation normalization):** Merges `const o = {}; o.a = 1; o.b = fn;` into `const o = { a: 1, b: fn };` **even when `o` later escapes**, then folds immediate/local property reads. Currently `passes/propagate.rs` aborts completely if an object escapes!
2. **`json-parse` folding with `__proto__` safety guard:** Rewrites `JSON.parse('{"a":1}')` → `{ a: 1 }` (widely used by Webpack/esbuild/obfuscators for large lookup tables). **Crucial edge case:** if the parsed JSON object contains own key `"__proto__"`, emit computed `["__proto__"]: ...` or skip—emitting `{ __proto__: x }` mutates the prototype instead of defining an own property!
3. **Missing unminify idioms in `format/deminify.rs`:**
   - **Yoda flipping:** `"foo" === x` → `x === "foo"`, `0 < n` → `n > 0`.
   - **De Morgan boolean inversion:** `!(a && b)` → `!a || !b`, `!(a || b)` → `!a && !b` (restrict `<`/`<=`/`>`/`>=` inversion strictly to provably non-NaN Int32/string operands).
   - **`boolean-if`:** `if (a) return true; else return false;` → `return Boolean(a);` and `a ? true : false` → `Boolean(a)`.
   - **`split-for-loop-vars`:** Hoist unrelated initializer bindings (`for (var a = 1, b = 2, i = 0; i < n; i++)`) out of `for` heads when unreferenced in `test`/`update`.
4. **Declarative AST matcher combinators:** A small zero-alloc Rust matcher/capture combinator trait over `oxc_ast` would drastically simplify nested `match` pyramids in `antidebug`, `bundle`, `unflatten`, `vm`, and transpiler-reversal passes.

### 1.2 `REstringer` & `flAST` (`HumanSecurity/restringer`, `HumanSecurity/flast`)
- **Architecture:** `flAST` flattens AST + scope references into an indexed node array, buffering edits in `Arborist` and splitting passes into `safe/` (run to fixpoint) and `unsafe/` (run after safe converges, then loop). *(Note: `oxc_semantic::AstNodes` already gives $O(1)$ `parent_node(node_id)` + `ancestors(node_id)` without a second tree.)*
- **Stealable Safe Passes:**
  - `unwrapFunctionShells`: Unwraps single-return closure/IIFE shells (`function f() { return "x"; }`, `(() => expr)()`).
  - `resolveMemberExpressionsLocalReferences`: Tracks local array/object aliases (`const a = arr; a[0]`) for heterogeneous arrays where read indices are never mutated.
  - `replaceEvalCallsWithLiteralContent`: Whenever `eval(lit)` or `new Function(args, body_lit)` receives a constant string *mid-fixpoint* (not only at top-level unpack), parse and splice the AST directly in place.

### 1.3 `synchrony`, `ben-sb`, `kuizuo`, `JStillery`, `JSIMPLIFIER`
- **`synchrony` (`relative/synchrony`):** Cross-scope `LiteralMap` reconstruction for `splitStrings` + CFF proxy objects nested inside outer scopes, and interleaving `Simplify` between every heavy structural pass so new constants immediately unblock the next structural transform.
- **`ben-sb/obfuscator-io-deobfuscator`:** Transitive **chained proxy functions** (`p1(a, b) => p2(b, a)`) and **parameter-reordering proxies**. Note that `passes/wrappers.rs` currently rejects any wrapper whose parameters appear out of left-to-right order—relaxing this check whenever all call-site arguments pass `is_pure()` immediately unlocks argument-shuffling proxies safely!
- **`kuizuo/js-deobfuscator`:** **Call-frequency & array-length scoring** for decoder discovery (`call_count >= K && args mostly literals && body indexes large literal array`), providing a template-independent fallback when custom obfuscators tweak `obfuscator.io` decoder shapes.
- **`JStillery` (`mindedsecurity/JStillery`):** Partial evaluation with `Value::Unknown` placeholders—allowing `["a", unknown, "b"][0]` → `"a"`, `({ a: 1, b: unknown }).a` → `1`, and partial function specialization `fn(0, x)`.
- **`JSIMPLIFIER` (`XingTuLab/JSIMPLIFIER`):** Pre-parser syntax/escape-repair normalizer (fixing broken hex/octal/unicode escapes and line continuations before parsing).

### 1.4 Reusing `oxc_ecmascript` & `oxc_minifier` Insights
`crates/deobfuscate` already depends on `oxc_* = 0.158.0`, yet hand-rolls `transform/literals.rs` and `analysis/purity_expr.rs`:
- **Adopt `oxc_ecmascript`** (`ConstantEvaluation`, `MayHaveSideEffects`, `ToBoolean`, `ToInt32`, `ToJsString`) directly for 100% ECMA-262-compliant constant folding and purity checks (`BigInt`, `-0`, `NaN`, `Infinity`, `in`/`instanceof` on literals, `/*#__PURE__*/`, `@__NO_SIDE_EFFECTS__`).
- **Avoid raw `oxc_minifier::Minifier::minify`**, which shrinks readability (`true` → `!0`, `if(a)b()` → `a&&b()`, `SequenceExpression` merging). Instead adapt **only** readability-improving peephole ideas (`replace_known_methods`, `remove_dead_code`, `minimize_conditions` like `if (!!a)` → `if (a)`, and `swc`'s `(x | 0) | 0` → `x | 0` / `typeof (a + "") === "string"`).

---

## 2. Modern Production JS Unbundlers & Transpiler Decompilers (`wakaru`-Grade)

Auditing `src/extract/bundle.rs` (662 LOC) reveals it lags significantly behind `wakaru` (`pionxzh/wakaru`, which also migrated its core to Rust).

### 2.1 Fixing Webpack 4/5 Detection in `extract/bundle.rs`
Currently `bundle.rs:176-190` requires unminified factory parameter names (`module`/`exports`/`require`) and picks only the single largest candidate table (`lines 256-261`):
1. **Structural Bootstrap Detection (Defeats Minified `(e, t, n)` Params):** Detect the Webpack loader function `r(id)` structurally by matching: (a) cache lookup `if (cache[id]) return cache[id].exports;`, (b) cache allocation `var m = cache[id] = { exports: {} }`, (c) module invocation `modules[id].call(m.exports, m, m.exports, r)` or `modules[id](m, m.exports, r)`, and (d) `return m.exports;`. This yields the exact `modules` table (whether `ObjectExpression` **or sparse `ArrayExpression` with holes**!), positional `(module, exports, require)` slots regardless of minified names, and entry ID (`r(r.s = 42)` / `r.O(...)`).
2. **Behavioral Param-Role Inference in Chunks:** For `.push([[chunkIds], modules, runtimeEntryFn])`, infer parameter roles by usage inside each factory (`p(lit)` / `p.d` / `p.r` / `p.n` / `p.e` → `require`; `p.exports = ...` → `module`; `req.d(p, ...)` / `p.foo = ...` → `exports`), extract the 3rd `runtimeEntryFn` element, and extract **all** valid tables in a multi-chunk file rather than only the largest one.
3. **Webpack Runtime Helpers → `un-esm` Reconstruction:** Identify minified `n.r`, `n.d`, `n.n`, `n.o`, `n.t`, `n.e`, `n.g` by body/call shape and reconstruct clean ESM `import`/`export` statements when no dynamic/conditional `require` prevents it (e.g., `n.d(exports, { a: () => x })` → `export { x as a }`, `n.n(mod)()` → default import).

### 2.2 Modern Production Bundlers Missing from `extract/`

| Bundler | Structural Signature | Pure-Rust Unpacking Strategy |
|---|---|---|
| **Rollup / Vite (Scope-Hoisted ESM)** | No module table; top-level flattened scope with `$1`/`$2` suffixes, `__vitePreload`, `createCommonjsModule` | Build top-level `SymbolId` dependency graph → Tarjan SCC + community partitioning anchored on CJS wrappers, dynamic-import chunks, export clusters, and sourcemap/comment boundaries → synthesize module files + `import`/`export` edges. |
| **Turbopack (Next.js 15/16)** | `(globalThis.TURBOPACK = ...).push([chunkId, { "[project]/...": (ctx) => ... }])` | Match `TURBOPACK.push` payload → extract keyed modules (often preserving original file paths!) → rewrite `ctx.r`/`ctx.s`/`ctx.v`/`ctx.i`/`ctx.n` to `require`/`export`/`import`. |
| **Minified esbuild (`__esm` + helpers)** | Current `bundle.rs` checks literal `__commonJS*` only; minified esbuild renames `__commonJS`, `__esm`, `__export`, `__toESM` | Match helper bodies **structurally** (`t \|\| (0, e[Object.keys(e)[0]])(...)`) to extract both `__commonJS` and `__esm` module objects and rewrite `__export` getter loops into `export`. |
| **Metro (React Native)** | `__d(function(g, r, i, a, m, e, d) { ... }, modId, [deps])` + `__r(entryId)` | Match `__d(...)` calls → resolve `r(d[k])`/`i(d[k])` via `depMap[k]` → rename positional params `(global, require, _importDefault, _importAll, module, exports, dependencyMap)`. |
| **Bun Single-File Executables** | Binary tail marker `\n---- Bun! ----\n` + 32-byte `Offsets` struct → `StandaloneModuleGraph` | Pure-Rust extractor (`src/extract/bun.rs`, like `zip.rs`/`wasm.rs`) reading embedded JS/TS modules and inline sourcemaps without executing the binary (`unbun` / `wakaru bun`). |
| **Google Tag Manager (`gtm.js`)** | `var data = { "resource": { "macros": [...], "tags": [...], "predicates": [...], "rules": [...] } }` | Extract Custom JS macros (`vtp_javascript`) and Custom HTML tags (`vtp_html`) into separate inspectable files + trigger/predicate graph. |

### 2.3 Transpiler-Reversal Passes (`untranspile/`) — Missing Today
Adding transpiler reversal bridges production minified/compiled bundles back to readable modern JS/JSX:
1. **`un-async-await`:** Recognize Babel `_asyncToGenerator(regeneratorRuntime.mark(...))` and TypeScript `__awaiter` / `__generator` state machines. Reuse our dominator-tree CFG structurer (`cfg_unflatten.rs`): map `ctx.next = K; return expr;` / `return [4, expr];` to `await expr` + edge `→ K`, inline `ctx.sent` / `_a.sent()` when single-use, recover `try`/`catch`/`finally` from `ctx.catch` / `_a.trys`, and structure into `async function`.
2. **`un-jsx` (under `ProfileSet::react`):** Reverse `React.createElement(tag, props, ...children)` and `_jsx`/`_jsxs`/`_jsxDEV` + `Fragment` back to JSX syntax (`<Comp a={1} {...rest}>...</Comp>`).
3. **`un-es6-class`:** Reverse `_inherits` + `_createClass` + `_classCallCheck` (Babel) and `__extends` IIFEs (TS) back to ES6 `class Foo extends Bar { constructor(...) { super(...); } ... }`.
4. **`un-optional-chaining` & `un-nullish-coalescing`:** Collapse `(_a = o) === null || _a === void 0 ? void 0 : _a.p` → `o?.p` and `(_a = e) !== null && _a !== void 0 ? _a : d` → `e ?? d`.
5. **`un-spread`, `un-parameter-default`, `un-parameter-rest`, `un-template-literal`, `un-enum`:** Restore `{ ...a, ...b }`, `[...arr]`, `function f(a = def, ...args)`, template literals from `.concat(...)`, and TS enum metadata.

---

## 3. Transferable Techniques from Binary & WASM Deobfuscators

1. **`D-810` / `d810-ng` Temp-Chain Reconstruction & `KnownBits`:**
   - Before running `mba.rs`, fold single-use local temporaries within a basic block (`var t1 = a ^ b; var t2 = a & b; t1 + 2 * t2`) so MBA and opaque-predicate passes see complete expression trees rather than fragmented AST subtrees.
   - Generalize `mba.rs` SiMBA truth-table projection from $t \le 2$ to $t \in [1..4]$ via Fast Möbius Transform ($O(t \cdot 2^t)$) and add `KnownBits` `(zeros: u32, ones: u32)` propagation.
2. **Binary Ninja MLIL SSA & Ghidra `Heritage`:**
   - Build a reusable per-function CFG + Braun SSA overlay (`src/analysis/ssa.rs`) for obfuscated functions—replacing ad-hoc AST single-write checks across `propagate`, `const_pool`, `dead`, `cfg_unflatten`, and `vm` with flow-sensitive SCCP, DSE, and computed-state CFF resolution.
3. **`angr` `SAILR` (USENIX Security 2024) Post-Structuring Cleanups:**
   - Explicitly invert compiler/minifier CFG artifacts: flatten early-return guard clauses, clean `while (true) { if (!c) break; ... }` → `while (c) { ... }` and `do { ... } while (c);`, and strip redundant trailing `continue`/`break L`.
4. **`wasm-decompile` Abstract-Stack Expression Recovery:**
   - Maintain a symbolic operand stack across basic blocks, inlining single-use pushes into nested expressions and spilling to temporaries only on multi-use (`DUP`/`SWAP`), side-effect barriers, or control-flow merges—upgrading both `passes/vm.rs` and `extract/wasm.rs` (moving `wasm.rs` beyond raw WAT disassembly).
5. **`Triton` / `Miasm` / `msynth` Backward Handler Slicing:**
   - Replace `vm.rs`'s brittle syntactic `switch`-case AST matcher with: (1) structural VM state detection (supporting both `switch` and function-array dispatch `ops[code[ip++]]()`, plus `stack[--sp]`), (2) backward data-dependency slicing from VM state writes (`stack`, `regs`, `ip`, `return`) to strip dead/junk handler statements, (3) symbolic summary + `mba` simplification + `msynth`-style I/O signature matching, and (4) bytecode CFG reconstruction fed into Ramsey's structurer.
