# 03 — Commercial Anti-Bot JS Protections, Commercial Obfuscators & Bytecode Packers

In keeping with `GOAL.md`, **no vendor-specific or site-specific hacks belong in `crates/deobfuscate`**. Instead, analyzing real-world commercial anti-bots and obfuscators exposes the exact general-purpose primitives that a frontier deobfuscator must resolve across *any* target.

---

## 1. Commercial Anti-Bot JS Protections & Custom VMs (2020–2026)

### 1.1 Akamai Bot Manager (v2 / v3)
- **Obfuscation Primitives & Traps:** Large sensor scripts (`_abck`, `sensor_data`) stacking shuffled/rotated string pools, nested `switch`-based control-flow flattening (CFF), arithmetic/bitwise state machines, and (in v3) nested bytecode VM interpretation. Anti-analysis traps use `Function.prototype.toString` integrity checks, timing deltas (`Date.now()`/`performance.now()`), and self-checking payload hashes.
- **Why Naive Static Fails:** Dispatcher tables, state encodings, and rotation offsets mutate every build; nested VMs hide control-flow edges inside data arrays.
- **General-Purpose Resolution:** Static SSA lifting + $k$-switch CFF unflattening for outer layers + Pushan-style VPC-sensitive partial evaluation (or opt-in trace-assisted handler clustering) + semantic side-effect isolation for `toString`/timing guards.
- **Public References:** `proofofbots/web-re-toolkit`, `akamai-internals`, `OneWinged-ShunKaido/akamai-xp1m-teardown`, `drakoarmy/akamai-vm-reverse`.

### 1.2 PerimeterX / HUMAN Security
- **Obfuscation Primitives & Traps:** Multi-stage collector/beacon bundles employing XOR/Base64 string decoders, dynamically synthesized functions (`Function`/`eval`), flattened CFF dispatchers, and integrity checks on native prototypes and DOM event properties (`isTrusted`).
- **Why Naive Static Fails:** Runtime-synthesized sub-modules are absent from the initial AST; scope-indirected helper proxies defeat local-only constant propagation.
- **General-Purpose Resolution:** Interprocedural def-use analysis + partial evaluation of pure table/string initializers + `eval`/`Function` sink capture (static via `eval::Machine` or opt-in concolic sink hooks) feeding unpacked ASTs back into the fixpoint loop.
- **Public References:** `waterbili/PerimeterX_RE`, HUMAN Security's own `restringer`/`flAST` public architecture.

### 1.3 Cloudflare Turnstile & Challenge Platform (`/cdn-cgi/challenge-platform/`)
- **Obfuscation Primitives & Traps:** Two-stage loader (`api.js`) + dynamically fetched custom VM executing string/byte-array encoded bytecode inside flattened `while`/`switch` dispatchers. Traps check `Function.prototype.toString`, `Proxy` detection, stack-trace shapes (`Error().stack`), and event trust flags.
- **Why Naive Static Fails:** Core sensor logic lives inside custom bytecode rather than JS syntax; opcode indices and string tables rotate frequently per deployment.
- **General-Purpose Resolution:** Structural interpreter-loop detection (identifying PC/stack/register state tuples in SSA), backward handler slicing, Pushan VPC-sensitive specialization + compiler DCE/SCCP to lift bytecode into structured JS.
- **Public References:** `CircuitSavage/cloudflare-turnstile-reversed`, `rythampkhandelwal/Cloudflare-Turnstile-Loader-Reverse`.

### 1.4 Kasada (`ips.js` / `p.js`)
- **Obfuscation Primitives & Traps:** Proprietary stack/register bytecode VM paired with compute-heavy PoW and occasional `.wasm` payloads. Features heavy bytecode noise, decoy paths, `debugger`/DevTools traps, and native-prototype integrity probes.
- **Why Naive Static Fails:** Proprietary per-build bytecode ISAs intertwined with decoy instructions defeat linear AST sweeps and static opcode hardcoding.
- **General-Purpose Resolution:** Recursive-traversal disassembly over identified VM fetch-decode-execute loops (as documented in `nullpt.rs` *"Devirtualizing Nike.com's Bot Protection"*), handler-level backward slicing + SiMBA/e-graph collapsing of decoy arithmetic, and unified lifting of JS VM + WASM blocks.
- **Public References:** `nullpt.rs` (Kasada VM Parts 1 & 2), `proofofbots/web-re-toolkit`.

### 1.5 DataDome
- **Obfuscation Primitives & Traps:** Interstitial and tag scripts embedding a custom JS VM whose stack, registers, opcodes, and IP map into a **single packed typed-array layout**; bytecode arrives as Base64 + PRNG noise arrays; opcode mappings rotate per build.
- **Why Naive Static Fails:** Unified typed-array memory aliases stack and register accesses together, breaking variable-level def-use tracking.
- **General-Purpose Resolution:** Index-sensitive array abstraction / scalar replacement on VM state slots + backward slicing (or opt-in trace tainting) to separate PRNG noise from semantic ops, followed by SSA `mem2reg` + DCE.

### 1.6 Shape Security / F5 Distributed Cloud Bot Defense
- **Obfuscation Primitives & Traps:** **Per-request polymorphic JS rewriting**—randomizing AST shape, identifiers, literal encodings, control flow, and VM layouts on every HTTP response, combined with DOM/environment integrity traps.
- **Why Naive Static Fails:** Polymorphism destroys syntactic stability across requests, breaking any template or signature matcher.
- **General-Purpose Resolution:** 100% semantics-driven canonicalization over normalized `JSIR` (SSA construction, SiMBA/e-graph expression simplification, dominator-based CFG structuring, and value-based constant propagation) rather than syntactic templates.

### 1.7 Castle.io (`c.js`), Arkose Labs, Imperva/Incapsula (`reese84`/`__utmvc`), ThreatMetrix
- **Obfuscation Primitives & Traps:**
  - *Castle.io:* Packed token generators with dense constant pools, multi-layer encoding, and `DataView`/typed-array serialization.
  - *Arkose Labs:* Dynamic inline scripts, custom bytecode VMs, and frequent structural churn.
  - *Imperva/Incapsula (`reese84`):* Hex-encoded string tables, CFF state machines, and **curried-thunk / Continuation-Passing Style (CPS) functional VMs** (`op(a)(b)(k)`).
  - *ThreatMetrix:* AST flattening (`js-ast-flatten`), obfuscated telemetry collectors, and multi-stage packing.
- **General-Purpose Resolution:** Multi-round fixpoint loop (unpack → decode pools → CPS thunk defunctionalization → $k$-switch CFF unflattening → DCE → repeat) plus opt-in trace capture for runtime-materialized payloads.
- **Public References:** `yubie-re/castleio-gen`, `sofianeelhor/ghostwire`, `botswin/Imperva-Privacy-Research`, `ThreatMetrix/js-ast-flatten`.

---

## 2. Commercial & Adversarial JS Obfuscators & Bytecode Packers

### 2.1 JScrambler
- **Primitives & Traps:** Self-defending regex/`toString()` formatting traps (infinite loop if AST is reformatted), domain/date locks, polymorphic string matrices, hash/matrix-driven CFF, opaque predicates, dead-code injection, calculator/proxy objects, and JS virtualization.
- **Why Naive Static Fails:** Naive JS sandboxes hang when formatted source fails `toString()` regexes; matrix-driven CFF and opaque predicates resist syntactic switch matching.
- **General-Purpose Resolution:** Do not reformat before evaluating self-defending checks (or neutralize pure `toString()`-regex integrity probes via side-effect/taint isolation); discharge opaque predicates via `Tnum × Interval × Congruence` + `oxiz`; inline proxy/calculator wrappers interprocedurally; unflatten CFF via $k$-switch AI + Ramsey structuring.
- **References:** `Ciarands/jscrambler-deobfuscator`.

### 2.2 PreEmptive JSDefender
- **Primitives & Traps:** Code virtualization, math-guarded string encryption, domain/anti-debug locks, and encrypted function bodies unsealed at runtime via `eval`/proxy boundaries.
- **Why Naive Static Fails:** Encrypted payloads materialize only after environment-checked runtime guards pass.
- **General-Purpose Resolution:** Dead-branch/guard identification + deterministic pure-Rust partial evaluation (or opt-in concolic execution) of decryption routines to recover cleartext ASTs.
- **References:** `0v41n/jsdefender-deobfuscator`, `some-say/JSDefender-Deobfuscator`.

### 2.3 `obfuscator.io` (`javascript-obfuscator`) & JShaman
- **Primitives & Traps:** Rotated string arrays with Base64/RC4 encoding, chained proxy/wrapper functions, CFF (`while`/`switch` with split state strings), dead-code injection, identifier mangling, self-defending/debug-protection loops; JShaman also uses local pseudo-stack arrays (`var _s = [...]`) and matrix/XOR literal tables.
- **Note on `crates/deobfuscate`:** Already handles core `obfuscator.io` and JShaman pseudo-stacks well; remaining gaps are **v5+ encrypted/VM extensions**, deep **parameter-reordering chained proxies**, and **multi-exit CFF**.

### 2.4 `js-confuser` v2
- **Primitives & Traps:** `RGF` (Runtime-Generated Functions via `Function`), `variableMasking` (rest-parameter array indirection), `stack` / `shuffle` / `duplicateLiteralsRemoval`, `opaquePredicates`, `dispatcher` (centralized router), `globalConcealing`, `calculator` (binary-op switch proxies), `movedDeclarations`, and `astScrambler`/VM virtualization.
- **Note on `crates/deobfuscate`:** Already handles `RGF`, `variableMasking`, `stack`, and `SwitchExpr` (`calculator`) basics; remaining gaps are **interprocedural `dispatcher` devirtualization when arguments are dynamic**, **computed-arg `globalConcealing`**, and **full AST virtualization**.

### 2.5 JS-to-WASM & Engine Bytecode Packers (`bytenode`/V8, Hermes, QuickJS, Emscripten)
- **Primitives & Traps:** Compilation to V8 Ignition `.jsc` snapshots (`bytenode`), Meta Hermes `.hbc` bytecode (magic `c6 1f bc 1e`, register ISA + string/env tables), QuickJS bytecode, or Emscripten/AssemblyScript `.wasm`—often wrapped in outer JS obfuscation.
- **General-Purpose Resolution:** Format-aware frontend lifters (Hermes `.hbc` / QuickJS / `.wasm` / V8 `.jsc` → unified SSA `JSIR`) followed by standard compiler decompilation passes (constant folding, type/expression recovery, Ramsey CFG structuring, DCE).
- **References:** `P1sec/hermes-dec`, Symbiotic Security `hermes-decomp` (Rust), `Pilfer/hermes_rs`, `hasherezade/jsc_deobfuscator`.

---

## 3. Target-Agnostic Primitive-to-Countermeasure Matrix

Every commercial protector above composes from three target-agnostic barrier classes, each mapped to general passes in `crates/deobfuscate`:

| Barrier Class | Concrete Commercial Primitives | Pure-Rust Static Countermeasure | Opt-In Sandbox / Concolic Fallback |
|---|---|---|---|
| **1. Data & Expression Obfuscation** | Rotated/RC4/XOR string pools, `variableMasking`, `calculator` proxies, `DataView`/byte pools, Int32/poly MBA, `Symbol.toPrimitive` | `eval::Machine` (`IndexMap` + `DataView` + `Value::Unknown`), D-810 temp-chain folding, 4-var SiMBA + GAMBA + `egglog`, `ascent` points-to | Sandboxed `boa_engine` / `rquickjs` pure-initializer capture when decoders use unsupported host/ES quirks |
| **2. Control-Flow Obfuscation** | Switch/string-split CFF, XORed/computed state CFF, exception `throw`/`catch` CFF, curried CPS thunks, opaque predicates, `toString()`/timing traps | `Tnum × Interval × Congruence` + backward-bounded `oxiz` SMT, $k$-switch AI CFF, CPS defunctionalizer, Ramsey "Beyond Relooper" + node splitting + SAILR | Trace-informed CFG skeleton synthesis (Mariano et al. OOPSLA '24) + `FixedClock` anti-debug bypass |
| **3. Virtualization & Dynamic Materialization** | Stack/reg VMs, unified typed-array VMs (DataDome), polymorphic/merged handlers, `RGF`/encrypted `eval`, `.wasm`/`.hbc`/`.jsc` | Structural VM loop detector + backward handler slicing + **Pushan VPC-sensitive 1st Futamura projection** + bytecode CFG; `wasmparser`/`wasmi` + `.hbc` lifter | OXC-instrumented VM trace hooks in `boa_engine` + MultiSE value summaries + Triton-style IR slice optimization |
