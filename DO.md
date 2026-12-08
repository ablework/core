  Here is a self-contained hand-off prompt ready to paste directly into your implementation agent:

    # Mission: Implement the Post-N8 Frontier Upgrades for `crates/deobfuscate` (Phases N9–N14)

    You are upgrading the pure-Rust JavaScript deobfuscator at `crates/deobfuscate` inside `/home/drktgh/github/ablework/core`.

    > **Current Status (Phases N9–N13 Complete; Phase N14 Remaining):**
    > Phases **N9, N10, N11, N12, and N13** are complete and verified in `ablework/core` (`deobfuscate`: 332+1 default, 333 `--features wasm-eval`; all 14 workspace crates passing; `test-verifier.mjs` Recall 10/10, FPR 0/2; `semantic.mjs` PASS 3/3; `bench-families.mjs` 28/28 exec, 27/28 recovered, 27/28 signal-clean, avg 98/100; `bench-geist.mjs` 142/142, 100.0% Precision/Recall, 0.0% FPR; detailed history in `JOURNAL.md`).
    > **Only Phase N14 remains** (Blueprint H opt-in `sandbox-boa` + Alive2/TurboTV `oxiz` SMT rewrite verification).

    ## 1. Required Reading First (Before Writing Any Code)
    Read these files in order to establish exact ground truth and constraints:
    1. `GOAL.md` (authoritative — wins on any conflict)
    2. `crates/deobfuscate/ARCHITECTURE.md` and `crates/deobfuscate/Cargo.toml`
    3. The full post-N8 frontier research corpus in `frontier-research/`:
       - `frontier-research/README.md` (scope, execution boundaries, scorecard)
       - `frontier-research/01-baseline-and-gap-audit.md` (already-shipped N0–N8 passes — do NOT duplicate — plus exact file/line bugs & scaling
       friction)
       - `frontier-research/07-algorithm-blueprints.md` (Blueprints A–H: exact structs, passes, algorithms, bounds, invariants)
       - `frontier-research/08-post-n8-roadmap-and-benchmarks.md` (sequenced Phases N9–N14, risk register, kill criteria, benchmarks)
       - Reference `02`–`06` and `09` as needed for paper details, bundler/transpiler specs, malware/extension evasion vectors, and Rust crate
       APIs/licenses.

    ## 2. Hard Constraints & Architectural Boundaries
    - **Strictly follow `GOAL.md`:**
      - General-purpose passes only — **zero** file-specific, vendor-specific, or site-specific hacks anywhere in `crates/deobfuscate`.
      - **Primary tier (default):** 100% pure Rust, 100% static. Zero Node.js/V8/browser execution, zero network/FS/clock reads.
      - **Secondary tier (opt-in only, Phase N13–N14):** Pure-Rust embedded sandbox / concolic tier gated strictly behind Cargo features
      (`wasm-eval` for `wasmi`; `sandbox-boa` for `boa_engine`; optional `sandbox-quickjs` for `rquickjs`) and explicit opt-in CLI/options flags
      (`--allow-sandbox`, `--wasm-eval`). Default pipeline MUST remain 100% static.
      - **No LLM / neuro-symbolic core dependency.** Deterministic local `SymbolId` + Source Map VLQ naming only.
    - **License hygiene (workspace is `MIT OR Apache-2.0`):**
      - Permitted crates: `oxc_*` (pinned `0.158.0`), `oxc_ecmascript`, `oxc_traverse`, `petgraph`, `ascent`, `egg`/`egglog`, `oxiz`, `varisat`,
      `cranelift-isle`, `wasmparser`, `wasmprinter`, `walrus`, `wasmi`, `boa_engine`, `rquickjs`, `indexmap`, opt-in `bitwuzla`/`rsmt2`.
      - **Forbidden:** `splr` (MPL-2.0), `nova_vm` (MPL-2.0), `v8`/`deno_core`, `swc` (duplicates OXC), and raw `oxc_minifier::Minifier::minify`
      (hurts deobfuscated readability — mine `oxc_ecmascript` and readability-preserving DCE/known-method ideas only).
    - **No regressions:**
      - Every existing unit/integration test must keep passing (`deobfuscate`, `cli`, `geist`, `signal`, `ext`).
      - Determinism: two runs on identical input must produce byte-identical manifests and recovered output.
      - Performance: profile before/after each phase (`DEOBF_TIMING=1`, `tests/scale.rs` 50k-line bundle, and `GOAL.md` budget `max(60, 60 * ceil(kb
      / 100))` seconds). Never regress throughput without documenting why in `NOTES.md`.
    - **No duplicate logic:** Grep existing helpers/passes before adding new ones; reuse `cfg_dom.rs`, `extract/inflate.rs`, `oxc_semantic`,
    `oxc_ecmascript`, etc.
    - **Documentation:** Record every landed phase, benchmark before/after delta, design decision, and dead end in `JOURNAL.md` (working scratchpad
    in `NOTES.md`). Update `crates/deobfuscate/ARCHITECTURE.md` as modules evolve.

    ## 3. Execution Order (Implement & Verify One Phase at a Time)
    Do NOT jump ahead to later phases until the current phase builds cleanly, passes all tests + verification gates, and has a clean `JOURNAL.md`
    entry.

    ### Phase N9 — Architectural Fixes, Soundness Wiring & Drop-In Wins
    1. **Verification & Provenance (`verify.rs`, `edits.rs`, `transform/mod.rs`):**
       - Expand `EditReason` (`UnreachableDead`, `AntiDebug`, `CffScaffold`) and wire dormant `verify::host_sinks` (SHEFD, `check_host_sinks =
       true`) with provenance-aware drop accounting into `transform::run_rounds`.
       - Add per-pass rollback bisection when a round fails verification so one regressing pass doesn't discard all other edits in the round.
    2. **Scope & Performance Fixes:**
       - Replace whole-file substring `util::observes_bindings(source)` (`contains("eval(")`) with per-scope `oxc_semantic`
       `ScopeFlags::direct_eval()` / `with` checks.
       - Replace `cfg_unflatten.rs` whole-program `all_refs_inside` AST walk with $O(\text{refs})$ `unit.semantic.symbol_references(sym)`.
       - Share a single prelude-initialized `eval::Machine` across `calls::fold`, `passes::const_pool`, and `passes::unpack::fold_proxy_reads`
       within each round.
    3. **`eval::Machine` & Drop-In Passes:**
       - Replace `BTreeMap<String, Value>` in `Machine::objects` with insertion-ordered map (`IndexMap` or vec-map matching ECMA-262
       `OrdinaryOwnPropertyKeys`), fix `delete` to actually delete properties, and remove the leaked `Allocator` 64-source cap.
       - Adopt `oxc_ecmascript` (`ConstantEvaluation`, `MayHaveSideEffects`) in `transform/literals.rs` & `analysis/purity_expr.rs`.
       - Implement drop-in passes: `merge-object-assignments` (pre-propagation even when object later escapes), `JSON.parse` folding with
       `"__proto__"` safety guard, `yoda` / De Morgan / `boolean-if` / `split-for-loop-vars` in `format/deminify.rs`, pure argument-reordering
       proxies in `passes/wrappers.rs`, call-frequency scored decoder fallback in `calls/`, and expanded `passes/antidebug.rs` (`debugger`-timing,
       `outerWidth-innerWidth`, `console` getter probes, generic `fn.toString()` newline traps, `Error.prepareStackTrace`).

    ### Phase N10 — Adversarial Malware/Extensions + Modern Bundlers & Transpiler Reversal
    1. **Malware, Extensions & Stego (Blueprint G):**
       - Expand `passes/unicode_names.rs` + add `passes/unicode_stego.rs` for Variation Selectors (`U+FE00..FE0F`, `U+E0100..E01EF`), Unicode Tags,
       PUA, and ZWSP/Hangul runs inside strings, templates, and comments; add `Buffer.from`/`toString` + `for..of` codepoint iteration in
       `eval::Machine` (auto-unpacks GlassWorm).
       - Upgrade `extract/webext.rs`: DNR static/dynamic JSON CSP/header-strip auditing, `Offscreen`/`UserScripts` worlds, HTML inline `<script>`
       extraction, `SandboxEvalBridge` edges, non-JS VFS asset scanning (PNG trailing bytes / EXIF / `_locales/*.json` / standalone `.wasm`), and
       alias-aware `chrome.*`/`Reflect.get` tracking.
       - Expand `eval::Machine` + `passes/unpack.rs`: `Proxy` (`apply`/`has`/`ownKeys`/`construct`/`getOwnPropertyDescriptor`), `Reflect.*`, `with`
       scope frames + `passes/with_desugar.rs`, `Object.defineProperty` / literal getters, `OrdinaryToPrimitive`
       (`Symbol.toPrimitive`/`valueOf`/`toString`), `AsyncFunction`/`GeneratorFunction`/dynamic `import("data:...")`,
       `Number.prototype.toString(2..36)`, Annex-B HTML string wrappers (JScrewIt/JSFireTruck), and constant-key `crypto.subtle`
       (`AES-GCM`/`AES-CBC`/`SHA-256`).
       - Add `extract/html.rs` (SVG/img stego + static PNG canvas LSB reusing `extract/inflate.rs`), `extract/polyglot.rs` (`GIF89a`/JPEG/PDF/HTML
       carving), and `analysis/vendor_splice.rs`.
    2. **Production Unbundlers & Transpiler Reversal (Blueprint F):**
       - Upgrade `extract/bundle.rs` + add `extract/esm.rs`: structural minified Webpack 4/5 bootstrap detection (objects + sparse arrays +
       behavioral chunk param-role inference + multi-table extraction + inline sourcemap propagation on split bundles) +
       `__webpack_require__.{d,r,n,o,t,e,g}` → `un-esm`.
       - Add minified esbuild (`__commonJS`/`__esm`/`__export` body-shape matching), Turbopack (`TURBOPACK.push`), Metro (`__d`), Rollup/Vite
       scope-hoisted Tarjan SCC splitter, `extract/bun.rs` (`\n---- Bun! ----\n` SFE), and GTM (`gtm.js`).
       - Add `passes/untranspile/`: `un-async-await` (`regeneratorRuntime` / TS `__awaiter`+`__generator`), `un-jsx` (under `ProfileSet::react`),
       `un-es6-class`, `un-optional-chaining`, `un-nullish-coalescing`, `un-spread`/`rest`/`default`/`template-literal`.

    ### Phase N11 — Core Engine Leap: Mutable OXC AST + Selective SSA `JSIR` + `ascent` + Ramsey Structurer
    1. Migrate Tier-1 passes from text-span `Edit` splicing to `oxc_traverse` + `AstBuilder` in-place AST mutation + `oxc_codegen`, rebuilding
    `SemanticBuilder` cleanly at phase boundaries (eliminating 2× parse+semantic per round).
    2. Implement **Blueprint A & B**:
       - Selective per-function CFG + Braun SSA `JSIR` (`src/analysis/ssa.rs`) over `oxc_semantic::ControlFlowGraph` (lifting only obfuscated
       functions without unresolved `direct_eval`/`with`).
       - `ascent` Datalog whole-program points-to, callgraph, purity/escape, and decoder reachability.
       - Wegman–Zadeck SCCP + Aggressive DCE + Baek & Lee $k$-switch context-sensitive AI CFF unflattening (with explicit `try/catch` exception
       edges, `default:`, `for(;;)`, computed/XORed state updates).
       - Janssen–Corporaal controlled node splitting + **Ramsey "Beyond Relooper"** dominator-tree structurer (emitting labeled JS blocks/loops with
       zero code duplication) + SAILR post-structuring cleanups + Lockstep CFG Bisimulation validation.

    ### Phase N12 — Frontier Math & Partial Evaluation: SiMBA/GAMBA + `egglog` + Abstract Domains + `oxiz`
    1. Implement **Blueprint D**:
       - D-810 single-use temp-chain folding before MBA simplification.
       - 4-variable Fast Möbius Transform SiMBA ($O(t \cdot 2^t)$) + GAMBA non-linear/polynomial factoring & modular inverses.
       - Upgrade `mba_egraph.rs` to `egglog`/`egg` (adding `Shl`/`Shr`/`Ushr` + ProMBA-style SiMBA oracle unions + acyclic fast path on large
       files).
       - Zero-dep reduced-product domain (`src/analysis/domain.rs`: `JsTypeBitset × Tnum × Interval × Congruence × StringDomain`).
       - Backward-bounded SSA slicing ($k \le 25$ insts) into `PredicateSolver` trait backed by pure-Rust `oxiz` (`smt-pure`, ≤20 ms timeout,
       witness cross-checked) + optional feature-gated `bitwuzla`/`rsmt2`.
    2. Implement **Blueprint E**: `Value::Unknown(SymbolicHint)` partial evaluation in `eval::Machine`, ordered prelude table writes, and
    computed-argument decoder slicing.

    ### Phase N13 — Trace-Free Static JS VM Devirtualization & WASM Hybrid Evaluation
    1. Implement **Blueprint C** (`passes/vm.rs` + `passes/cps_vm.rs`):
       - `VMHunt`-style structural VM detection (`switch` & function-table dispatch, `stack[--sp]`, typed-array state slots) + boot-time bytecode
       decryption.
       - `Triton`-style backward handler slicing + `VMSpec` fast-path ISA decoding + **Pushan VPC-sensitive 1st Futamura projection** (recovering
       loops and full virtual CFGs without path SMT, bounded by `MAX_VM_STATES = 4096`) with JS interop opcodes (`GetProp`, `SetProp`, `Call`,
       `Construct`, `LoadGlobal`, `Throw`).
       - Virtual stack/register `mem2reg` + DCE + `wasm-decompile` expression recovery + Ramsey structuring; curried-thunk/CPS defunctionalizer for
       functional VMs.
    2. Upgrade `extract/wasm.rs` (Blueprint G): intercept post-fold `WebAssembly.instantiate` bytes from `eval::Machine`, parse
    `elem`/`call_indirect`/entropy/toolchain signatures, add expression-level lifting, and add feature-gated fuel/RAM-capped **`wasmi`**
    linear-memory decryption (`--wasm-eval`, zero WASI).

    ### Phase N14 — Opt-In Pure-Rust Sandbox / Concolic Tier & Formal Rewrite Verification
    1. Implement **Blueprint H** (`src/sandbox/`, feature-gated `sandbox-boa` / optional `sandbox-quickjs`, CLI `--allow-sandbox`): `boa_engine`
    with `FixedClock`, `RuntimeLimits`, allocation-capped globals, recording `eval`/`Function`/`Proxy` hooks, OXC-AST-instrumented VM/CFF trace
    hooks, MultiSE value summaries + trace-skeleton synthesis, and differential rollback oracle.
    2. Add CI/test-time **Alive2 / TurboTV-style** SMT rewrite-rule verification tests proving `egglog`/SiMBA/peephole rules preserve JS `ToInt32`
    and IEEE-754 `f64` (`-0.0`, `NaN`, `Infinity`) semantics.

    ## 4. Build, Test & Verification Commands (Use Low-Compute Flags)
    Always run Rust builds/tests with the workspace's low-compute flags:
    ```sh
    RAYON_NUM_THREADS=2 cargo test -j 1 -p deobfuscate
    RAYON_NUM_THREADS=2 cargo test -j 1 -p cli
    RAYON_NUM_THREADS=2 cargo test -j 1 -p geist
    ```
    After each phase:
    1. Run all unit & integration tests (including `tests/scale.rs`, and new unit tests covering every added pass
    and edge case).
    2. Run existing benchmark/equivalence scripts in `tools/` (`tools/bench-families.mjs --analyzer target/debug/analyzer`, `tools/test-verifier.mjs`, `tools/semantic.mjs`, `tools/bench-geist.mjs --analyzer target/debug/analyzer`, `tools/diff-trace.mjs`)
    and record before/after metrics (parse rate, execution match, Halstead/AST complexity reduction, runtime) in `JOURNAL.md`.
    3. Verify zero regressions on `GOAL.md` real-world targets (`fixtures/deobfuscate/`, `cv0`, etc.) strictly within the per-file time budget.

    Phases N9–N13 are complete; **continue with Phase N14** now: review `AGENTS.md`, `GOAL.md`, `JOURNAL.md`, and Blueprint H in `frontier-research/07-algorithm-blueprints.md` + `frontier-research/08-post-n8-roadmap-and-benchmarks.md`, implement with comprehensive unit tests, verify, and log final metrics to `JOURNAL.md`.
