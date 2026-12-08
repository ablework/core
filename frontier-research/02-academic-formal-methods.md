# 02 — Academic & Formal Program-Analysis Methods (2018–2026)

This document synthesizes cutting-edge academic research from security and PL venues (IEEE S&P, USENIX Security, ACM CCS, NDSS, PLDI, POPL, OOPSLA, ICFP, ICSE, ASE, EuroS&P, CGO, TOSEM, TSE) and maps each algorithm directly onto `crates/deobfuscate`—explicitly distinguishing **`[Static]`** (100% pure-Rust static core) from **`[Concolic]`** (opt-in pure-Rust embedded engine / trace-assisted tier).

---

## 1. JavaScript Static / Abstract / Symbolic Analysis & Partial Evaluation

### 1.1 Abstract Interpretation & Whole-Program Foundations

| System / Paper | Venue & Year | Core Algorithm | Adaptation to `crates/deobfuscate` |
|---|---|---|---|
| **TAJS** (Jensen, Møller, Thiemann; Andreasen & Møller) | SAS 2009 / OOPSLA 2014 | Flow- & context-sensitive JS abstract interpretation with product lattice `{Undef, Null, Bool, Num, Str, Obj(alloc)}`, **recency abstraction** (singleton vs summary alloc sites for strong updates), and `MaybeAbsent` prototype properties. | **`[Static]`** Do not run whole-program TAJS on arbitrary DOM code. Lift obfuscated functions to SSA CFG and apply **recency abstraction** on freshly allocated string tables, proxy maps, and VM state arrays so `t[k] = v` performs strong updates. |
| **SAFE / JISET / ESMeta** (Lee, Park, Ryu et al.) | FOOL '12 / ASE '20 / OOPSLA '22–'25 | Extracts executable & abstract JS semantics directly from ECMA-262 specification prose (`ToPrimitive`, `ToNumber`, `ToInt32`, `ToString`, `AbstractEquality`). | **`[Static]` + `[Concolic]`** Ground `eval::Machine` and `oxc_ecmascript`-backed folding in exact ECMA-262 coercion tables (`![]+[] === "false"`, `~~x`, `x>>>0`) to crush JSFuck/coercion predicates with zero JS runtime. |
| **JSAI** (Kashyap, Hardekopf et al.) | ACM FSE 2014 | Abstracting Abstract Machines (AAM) formulation with pluggable address/stack context sensitivity and reduced primitive products. | **`[Static]`** Apply **selective 1-CFA / value-sensitive context sensitivity** strictly to pure helper/decoder functions (e.g., `_0x4a2f(0x12, 'k')`) while remaining context-insensitive on general logic. |
| **Mopsa** (Monat, Ouadjaout, Miné) | ECOOP 2020 / VMCAI 2020 | Modular abstract interpretation where independent domains (`Types`, `Intervals`, `Congruences`, `Strings`, `Heap`) exchange facts via a clean `eval`/`exec`/`ask` reduction interface. | **`[Static]`** Blueprint for a zero-dependency Rust `trait AbstractDomain` supporting reduced-product queries (`TnumDomain × IntervalDomain × ConstSetDomain × StringDomain`). |
| **Reference String Domains** (Amadini, Gange, Schachte, Søndergaard, Stuckey) | 2018 | Reduced product of **Constant Set** ($K \le 32$), **Prefix/Suffix**, **Char Inclusion**, and **Length** (linked to numeric intervals). | **`[Static]`** Implement `StrVal = Bottom \| ConstSet(SmallVec) \| PrefixSuffix { prefix, suffix, len } \| Top` to resolve `split`, `slice`, `charCodeAt`, `atob`, and `window["ev"+"al"]` statically. |
| **Jelly** (Møller et al.) | Aarhus 2023–2025 | Scalable flow-insensitive subset-based points-to & call-graph analysis modeling CJS/ESM modules, prototypes, and callbacks. | **`[Static]`** Run lightweight subset-based points-to over `oxc_semantic` symbols (`ascent` Datalog) to resolve `proxyObj[key](...)`, cross-closure decoders, and bundle module graphs. |

### 1.2 Partial Evaluation & Dedicated JS Deobfuscation Architectures

- **JStillery** (Di Paola, 2015) & **1st Futamura Projection** (Futamura 1971; Jones et al. 1993):
  - *Algorithm:* Online partial evaluation with binding-time separation (static vs. dynamic) and unknown placeholder values (`Unknown`) alongside concrete values; specializes pure static subtrees and residualizes dynamic expressions.
  - *Adaptation (`[Static]`):* Upgrade `eval::Machine` with `Value::Unknown(SymbolicHint)` (carrying known array slots, known object keys, or `JsType`) so `["a", unknown, "b"][0]` → `"a"` and partial decoder specialization `fn(0, x)` works statically.
- **SAFE-Deobs** (*Optimizing Away JavaScript Obfuscation*, Herrera, **IEEE SCAM 2020**):
  - *Algorithm:* Formulates JS deobfuscation as standard compiler optimization over CFG/SSA IR—Wegman–Zadeck **SCCP**, aggressive **DCE**, copy propagation, and CFG pruning iteratively eliminate dead code, proxies, and constants.
  - *Adaptation (`[Static]`):* Validates lifting obfuscated functions from `oxc` AST into a Braun et al. (2013) **SSA CFG IR** (`JSIR`), running SCCP + GVN + DCE before structuring back to AST.
- **JSIMPLIFIER** (*From Obfuscated to Obvious*, Zhou, Ying, Chai, Wang, **NDSS 2026**, `arXiv:2512.14070`):
  - *Algorithm:* 4-stage hybrid pipeline: (1) syntax repair/normalization, (2) AST static passes (constant folding, proxy inlining, CFF unwinding, dead-branch removal), (3) **selective sandboxed dynamic execution** for encrypted string decoders, self-defending traps, and `eval`/`Function` unpackers feeding concrete values back into static passes, (4) optional renaming.
  - *Adaptation (`[Static]` + `[Concolic]`):* Validates our two-tier split—Stages 1–2 live 100% in the pure-Rust static core; Stage 3 maps cleanly to the opt-in `boa_engine`/`rquickjs` sandbox tier when static evaluation hits unsupported runtime constructs.
- **CASCADE** (*CASCADE: LLM-powered JavaScript Deobfuscator at Google*, Jiang, Kovuri, Tao, Tan, **arXiv:2507.17691**, 2025/2026):
  - *Algorithm:* Introduces **JSIR** (a structured MLIR-style compiler IR for JavaScript) decoupling deterministic compiler deobfuscation from downstream semantic analysis.
  - *Adaptation (`[Static]`):* Reinforces adopting a clean SSA `JSIR` with explicit JS scopes, closures, and exception edges rather than stretching text-span AST patches indefinitely.

### 1.3 Symbolic & Concolic Execution

- **Jalangi2 / MultiSE / ExpoSE** (Sen et al. **FSE 2013/2014**; Loring, Mitchell, Kinder **SPIN 2017**):
  - *Algorithm:* MultiSE prevents exponential path explosion by merging alternate paths into **value summaries** (`[(path_cond, val), ...]`). ExpoSE adds Z3 string/regex constraints.
  - *Adaptation (`[Concolic]`):* Avoid JS-to-JS source instrumentation (which triggers `Function.prototype.toString` integrity traps); embed shadow symbolic values (`Concrete(JsVal) | Symbolic(SymExpr)`) directly inside the opt-in Rust engine and adopt **MultiSE value summaries** at merge points inside flattened dispatchers.
- **JaVerT 2.0 & Gillian** (Santos, Maksimović, Gardner, **POPL 2019 / PLDI 2020 / POPL 2022**):
  - *Algorithm:* Compiles JS to minimal core IR (`JSIL`/`GIL`) modeling explicit property-cell heaps `(loc, prop) -> {value, writable, enumerable, configurable} | ∅`.
  - *Adaptation (`[Static]` + `[Concolic]`):* Adopt JSIL's descriptor-aware cell model in `eval::Machine` for sound `Object.defineProperty`, getter/setter, and prototype reasoning.

---

## 2. Mixed Boolean-Arithmetic (MBA) & Opaque Predicate Simplification

> **JS `ToInt32` Soundness Boundary:** JavaScript `+`, `-`, `*` operate in IEEE-754 `f64` (and `+` concatenates strings), whereas `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>` coerce operands via `ToInt32` ($\mathbb{Z}/2^{32}\mathbb{Z}$). All MBA rewrites **must** prove Int32 provenance on operands or an enclosing `| 0` / `>>> 0` / `Math.imul` wrapper.

### 2.1 Algebraic & Truth-Table MBA Solvers

- **MBA-Blast** (Liu et al., **USENIX Security 2021**):
  - *Algorithm:* Proves 1-bit $\leftrightarrow$ $n$-bit equivalence for linear MBA: any linear combination of bitwise expressions over $t$ variables is uniquely determined on $\{0, 1\}^t$ via Gaussian elimination in $2^t$-dimensional minterm space.
- **SiMBA** (Reichenwallner & Meerwald-Stadler, **ACM CheckMATE 2022**, `arXiv:2209.06335`):
  - *Algorithm:* Replaces Gaussian elimination with the **Fast Möbius Transform** (inclusion-exclusion over $\{0, -1\}^t$ ordered by Hamming weight): computes all $2^t$ conjunction-basis coefficients $\alpha_S = E(v_S) - \sum_{T \subsetneq S} \alpha_T \pmod{2^{32}}$ in **$O(t \cdot 2^t)$ time** (~32 wrapping subtractions for $t = 4$!), then greedily combines terms into minimal bitwise expressions.
  - *Adaptation (`[Static]`):* Immediately generalizes `passes/mba.rs` (currently $t \le 2$) to $t \in [1..4]$ in pure Rust (~250 LOC), solving arbitrary-depth 3–4 var linear MBAs in microseconds without hitting e-graph caps.
- **GAMBA** (Reichenwallner & Meerwald-Stadler, **IEEE EuroS&PW 2023**, `arXiv:2305.06763`):
  - *Algorithm:* Extends SiMBA to **non-linear / polynomial / nested MBAs**: (1) abstracts non-linear subtrees (`x * y`, shifts) as fresh pseudo-variables to expose outer linear MBA and runs SiMBA; (2) factors common terms and solves modular affine/polynomial inverses over $\mathbb{Z}/2^n\mathbb{Z}$ via Hensel lifting; (3) simplifies bottom-up.
  - *Adaptation (`[Static]`):* Pure-Rust wrapper around SiMBA for affine permutation polynomials $a \cdot x + b \pmod{2^{32}}$ and `Math.imul` quadratic MBAs used in state encodings and VM handlers.
- **Arybo** (Guinet, Eyrolles, Videau, **GreHack 2016**):
  - *Algorithm:* Bit-blasts into $n$ Boolean polynomials over $\mathbb{F}_2$ in Algebraic Normal Form (ANF).
  - *Adaptation (`[Static]`):* Useful selectively at small bitwidths ($n \le 8$, byte-level cipher/XOR decoders) where carry chains don't blow up.
- **NeuReduce (Algebraic Core)** (Feng et al., **Findings of EMNLP 2020**):
  - *Algorithm (non-ML):* Canonicalizes ASTs (flattening associative chains, sorting commutative operands, pushing `~` via De Morgan and `~x = -x - 1`) before simplification and SMT check.

### 2.2 Equality Saturation (`egg` / `egglog` / Cranelift `aegraphs`)

- **`egg`** (Willsey et al., **POPL 2021**) & **`mba-egg`** (Secret Club, 2022):
  - *Algorithm:* Non-destructive e-graph rewriting with deferred congruence closure and per-e-class abstract analyses.
  - *Adaptation (`[Static]`):* `passes/mba_egraph.rs` already implements a custom bounded e-graph; upgrading to `egg`/`egglog` removes manual e-matching boilerplate and adds lattice analyses (`Tnum × Interval`).
- **`egglog`** (Zhang, Willsey et al., **PLDI 2023**):
  - *Algorithm:* Unifies Datalog bottom-up fixpoint evaluation with equality saturation and lattice-valued functions in one engine.
  - *Adaptation (`[Static]`):* Pure-Rust crate (`egglog`, MIT). Allows joint relational facts (`is_int32(x)`, `known_mod(x, 2, 0)`) + algebraic/MBA rewrites in one declarative ruleset.
- **ProMBA** (Lee, Lee, Cho, Lee, **ACM TOSEM 2026**, `arXiv:2311.04419`):
  - *Algorithm:* Combines `egg` equality saturation with on-the-fly **bottom-up program synthesis**: when rules stall, synthesizes a smaller equivalent subtree, verifies it, inserts `orig == synth` into the e-graph, and re-saturates.
  - *Adaptation (`[Static]`):* Use `SiMBA`/`GAMBA` as the instant synthesis oracle inside `egg`/`egglog`, calling `egraph.union(id, synth_id)` without slow enumerative search. *(Stress-test benchmark: **Scrambler**, Lee et al., `arXiv:2603.03624`, 2026, uses `egg` Equality Expansion to generate adversarial MBAs.)*
- **Cranelift `aegraphs` & ISLE** (Fallin, **PLDI 2023**):
  - *Algorithm:* Single-pass acyclic e-graphs over SSA IR with deterministic ISLE rewrite rules—predictable linear-ish scaling on huge inputs.
  - *Adaptation (`[Static]`):* Use acyclic e-graphs over SSA `JSIR` across massive bundles (>50k LOC), reserving full cyclic saturation for flagged complex MBA trees.

### 2.3 Bit-Level Abstract Domains & SMT-Based Opaque Predicate Proving

- **Linux eBPF `tnum` (Tristate Numbers)** (Vishwanathan, Shachnai, Narayana, Nagarakatte, **CGO 2022**, `arXiv:2105.05398`):
  - *Algorithm:* Represents integers as `(value: u32, mask: u32)` (`mask=1` means unknown bit) with formally verified sound/optimal abstract transformers for `&`, `|`, `^`, `~`, `<<`, `>>`, `>>>`, `+`, `*`, plus reduced product with signed/unsigned intervals.
  - *Adaptation (`[Static]`):* ~200 LOC zero-alloc `Copy` Rust struct. Combined via reduced product with **Intervals** (Cousot & Cousot 1977) and **Linear Congruences** $a\mathbb{Z}+b$ (Granger 1989) (and optional **Octagons** Miné 2006 on small contexts), resolves 90%+ of bitmask/parity/range opaque predicates in microseconds without SMT.
- **LOOP** (Ming, Xu, Wang, Wu, **ACM CCS 2015**) & **Backward-Bounded DSE** (Bardin, David, Marion, **IEEE S&P 2017**):
  - *Algorithm:* LOOP checks predicate invariance ($\text{UNSAT}(\Phi \land P)$ or $\text{UNSAT}(\Phi \land \neg P)$). Backward-Bounded DSE avoids forward path explosion by slicing backward $k \in [5, 25]$ instructions along SSA def-use chains from a suspect branch and solving the tiny local slice via SMT.
  - *Adaptation (`[Static]`):* Pure-Rust backward SSA slicing + `oxiz` (pure Rust SMT, Apache-2.0) or opt-in `bitwuzla` discharges surviving complex opaque predicates in milliseconds. *(Mitigate single-path/hash anti-SMT traps from **Ollivier et al., ACSAC 2019** via strict per-query timeouts.)*

---

## 3. CFG Unflattening & Control-Flow Structuring

### 3.1 Control-Flow Structuring (CFG $\to$ Goto-Free JS)

Because JavaScript has **no arbitrary `goto`**, goto-free structuring is mandatory—and JS **natively supports labeled `block` (`L: { ... break L; }`) and labeled `loop` (`L: while (true) { ... continue L; break L; }`)**, giving exact target semantics for WebAssembly/Ramsey structurers!

| Algorithm | Venue & Year | Core Mechanism | Adaptation to `crates/deobfuscate` |
|---|---|---|---|
| **Beyond Relooper** (Norman Ramsey) | ICFP 2022 | Uses **only** `DomTree` + RPO numbering on a reducible CFG. Recursively walks dominator children: wraps back-edge targets in `while (true)` and dominated merge children ($\ge 2$ forward in-edges) in nested labeled `block`s (`break L_m;` / `continue L_h;`). **Zero code duplication, zero state vars.** | **`[Static]`** Gold-standard structurer replacing `cfg_unflatten.rs`'s single-exit limit and powering `vm.rs` + `un-async-await`. Reuses existing `cfg_dom.rs` `DomTree`! |
| **Controlled Node Splitting** (Janssen & Corporaal) | ACM TOPLAS 1997 | Detects irreducible multi-entry SCCs via Tarjan/DJ-graphs and clones the minimum-cost entry node until the CFG is 100% reducible. | **`[Static]`** Run directly before Beyond Relooper so even adversarial multi-entry loops structure cleanly into JS. |
| **SAILR** (Basque, Bajaj, Shoshitaishvili, Wang et al.) | USENIX Security 2024 | Identifies compiler optimizations that fracture CFGs (jump threading, tail duplication, shared epilogues) and explicitly inverts them prior to/after structuring. | **`[Static]`** Post-structuring cleanup: strip unused block labels, turn `while(true){if(!c)break; ...}` into `while(c){...}`, invert shared return trampolines, recover guard clauses. |
| **Dream & Dream++** (Yakdan et al.) | NDSS '15 / IEEE S&P '16 | Computes Boolean reaching conditions inside acyclic SESE regions, simplifies via Quine-McCluskey/BDD, emits goto-free `if`/`else`, recovers `&&`/`||` and eliminates dead temps. | **`[Static]`** Apply bounded reaching-condition cleanup inside small acyclic regions to turn redundant labeled `break` diamonds into clean `if`/`else` and `&&`/`||`. |
| **Rev.ng Comb** (Gussoni et al.) | ASIA CCS 2020 | Untangles intersecting CFG paths via bounded tail/epilogue duplication along dominator boundaries. | **`[Static]`** Duplicate small shared cleanup blocks ($\le N$ statements) when doing so eliminates an artificial label. |
| **Phoenix** (Brumley, Schwartz et al.) | USENIX Security 2013 | Iterative schema reduction (`seq`, `if`, `switch`, `while`, `do-while`) with edge virtualization fallback. | **`[Static]`** Schema matcher pass on top of Ramsey output to recognize idiomatic JS `if`/`switch`/`for`/`do-while`. |

### 3.2 Control-Flow Flattening (CFF) Unflattening

- **$k$-Switch Context-Sensitive Abstract Interpretation** (*Deobfuscation of Control Flow Flattening Based on Abstract Interpretation*, Baek & Lee, **IEEE TSE 2026**, DOI `10.1109/TSE.2026.3659437`):
  - *Algorithm:* Solves CFF **purely statically** without path explosion by splitting abstract states according to the last $k$ dispatcher switch/state-variable values, directly resolving `(block_i, state_val) -> block_j` edges even across nested CFF, multiple state variables, and XOR/arithmetic state updates (`state ^= 0x3a`).
  - *Adaptation (`[Static]`):* **Highest-priority CFF upgrade.** Replaces `cfg_unflatten.rs`'s fragile literal `state = CONST` matcher with general state-variable-sensitive abstract interpretation over SSA `JSIR`.
- **D-810 / D-810-ng** (eShard, 2020–2026):
  - *Algorithm:* Fast Tier-1 SSA reaching-definition tracker over dispatcher loops (`state = cond ? s1 : s2` phi-splitting) in $O(|E|)$ before escalating to heavier solvers.
- **Exception-Driven CFF** (`try { ... throw nextState; } catch (e) { switch (e) { ... } }`):
  - *Adaptation (`[Static]`):* Model `try`/`catch`/`finally` as explicit **exceptional CFG edges** carrying SSA exception parameter `e` in `JSIR`; the exact same $k$-switch AI pass then unifies normal and exception-driven CFF automatically.
- **Trace-Informed Compositional Synthesis** (Mariano, Wang, Pailoor, Collberg, Dillig, **OOPSLA 2024**):
  - *Adaptation (`[Concolic]`):* Fallback in the opt-in concolic tier when state transitions pass through opaque hashes, closures, or dynamic heap mutations.

---

## 4. VM Devirtualization (Static + Trace / Concolic)

### 4.1 Trace-Free & Partial-Evaluation VM Devirtualization (2025–2026 Breakthroughs)

- **Pushan** (*Trace-Free Deobfuscation of Virtualization-Obfuscated Binaries*, Sudhir, Basque, Shoshitaishvili, Wang et al., **arXiv:2603.18355** / NDSS 2027):
  - *Core Insight:* Decouples virtual CFG recovery from path satisfiability via **VPC-sensitive, constraint-free symbolic emulation**: tracks concrete/abstract Virtual Program Counter (`pc`) and VM dispatch state while leaving program data symbolic *without* invoking SMT solvers to check branch feasibility. Recovers 100% of reachable virtual paths (unlike trace-based tools!) and optimizes away VM plumbing.
  - *Adaptation (`[Static]`):* **Breakthrough fit for pure-Rust static JS VM devirtualization!** In JS VMs, the bytecode blob `B` and `init_ip` are usually statically recoverable constants:
    1. Specialize the JS VM interpreter loop w.r.t. `(pc, bytecode_blob, opcode_key)` — the **1st Futamura Projection**.
    2. Split worklist states by `(pc, virtual_call_depth)` while keeping runtime inputs (`window`, `arguments`, stack/register slots) as SSA `JSIR` values.
    3. Emit one `JSIR` basic block per `pc`, inline specialized handler bodies, emit conditional jumps on `JZ`/`JNZ` handlers without solving path conditions.
    4. Run SSA promotion (`mem2reg`) on `stack[i]`/`regs[i]`, Dead Store Elimination (removing `pc`/`sp`/`op` bookkeeping), SiMBA, and Beyond Relooper → clean devirtualized JS!
- **VMSpec** (*A Decompiler-based Approach against Virtual Machine Obfuscation*, Kilger, Auer, Andreas, **arXiv:2610.29566**, 2026):
  - *Core Insight:* Extracts a declarative ISA specification from handler bodies (`Opcode -> Vec<IrOp>`) and feeds it into a standard decompiler backend.
  - *Adaptation (`[Static]`):* Fast linear-time $O(|B|)$ path when a JS VM has clean per-opcode handlers; fall back to Pushan's VPC-sensitive partial evaluation when handlers are merged, polymorphic, or key-dependent.

### 4.2 Classical, Synthesis & Hybrid VM Techniques

- **Rolf Rolles** (*Unpacking Virtualization Obfuscators*, **USENIX WOOT 2009**): Foundational 4-step pipeline: detect dispatcher → lift handlers → build bytecode CFG → run compiler optimizations (`mem2reg`, DCE, constant prop).
- **VMHunt** (Xu, Ming, Fu, Wu, **ACM CCS 2018**): Structural VM loop signature (high-fanout dispatcher + monotonic bytecode cursor `pc` + operand stack/regs + immutable bytecode blob) + multi-granularity symbolic lifting.
- **Triton + LLVM Symbolic Deobfuscation** (Salwan, Bardin, Potet, **DIMVA 2018**): Dynamic taint slices away VM context updates (`pc`, `sp`), lifts surviving dataflow DAG to SSA IR, and runs `-O3` passes (`mem2reg`, `gvn`, `dse`). Adapted directly to our opt-in `[Concolic]` tier lifting into `JSIR` (no LLVM dependency).
- **Syntia** (Blazytko et al., **USENIX Security 2017**) & **Xyntia** (Menguy, Bardin et al., **ACM CCS 2021**): Black-box handler synthesis from I/O vectors; Xyntia replaces MCTS with Iterated Local Search (ILS) guided by Hamming/arithmetic distance (10–100× faster, zero SMT needed during search, pure Rust).
- **QSynthesis / QSynth** (David, Coniglio, Ceccato / Quarkslab, 2020–2021): Precomputed database of canonical 1–3 var expression ASTs indexed by 64-bit I/O fingerprints on 8 fixed test vectors → $O(1)$ subtree simplification in pure Rust.
- **CoDisasm** (Bonfante et al., **ACM CCS 2015**): Wave-based separation of dynamic unpacking stages from static analysis per stable code wave.
- **Loki** (Schloegel, Blazytko, Holz et al., **USENIX Security 2022**): Threat model showing composite key-dependent MBA handlers defeat 1-to-1 opcode classifiers—why Pushan's per-`pc` specialization + SiMBA/e-graphs is essential.

---

## 5. Deobfuscation Verification & Translation Validation

- **Alive2** (Lopes, Lee, Regehr et al., **PLDI 2021**):
  - *Algorithm:* Bounded SMT refinement checking ($\text{tgt} \sqsubseteq \text{src}$) over SSA IR.
  - *Adaptation (`[Static]`):* Validate every rewrite rule in `egglog`/`egg`/SiMBA/peephole libraries at test/CI time over exact JS `ToInt32` (BV32) + IEEE-754 `f64` (`-0.0`, `NaN`, `Infinity`) semantics.
- **TurboTV** (*Translation Validation for JIT Compiler in V8*, Kwon, Heo et al., **ICSE 2024**, `arXiv:2311.02895`):
  - *Algorithm:* First practical SMT translation validator for JavaScript IR using tagged JS values (`Smi | HeapNumber | Oddball | String | Object`), staged verification, and structural alignment.
  - *Adaptation (`[Static]`):* Reuse TurboTV's tagged `JsVal` SMT encoding in optional `--verify-rewrites` checks for JSIR passes.
- **Formal Verification for JS Regular Expressions** (Barrière, Pit-Claudel et al., **POPL 2026**):
  - *Algorithm:* Mechanized ECMA-262 regex semantics with contextual equivalence for regex rewrites/self-defending probe checks.
- **Lockstep CFG Bisimulation & Differential Execution (`[Static]` + `[Concolic]`):**
  - *Static:* Generalize `cfg_unflatten.rs`'s 64-path bisimulation check to verify every edge $(b_1 \to b_2)$ against its unflattened/relooped counterpart via the simulation relation `(obf_block, state_val) -> clean_block` (loop-free straight-line check!).
  - *Concolic:* Run original vs. deobfuscated code on identical concrete/concolic inputs in `boa_engine` (`FixedClock` + API call-log `Proxy`) and automatically roll back/bisect any pass that alters `(return_value, exception_tag, API_trace)`.

---

## 6. Benchmarks, Datasets & Standardized Metrics

| Benchmark / Suite | Source | Scale & Composition | Key Metrics for `crates/deobfuscate` |
|---|---|---|---|
| **JsDeObsBench** (Chen, Jin, Lin) | ACM CCS 2025 (`arXiv:2506.20170`) | **36,260 benign** JS programs (with executable I/O test suites) + **4,515 malicious** JS samples across 7 `obfuscator.io` transforms | **Syntax Match** (parse %), **Execution Match** (functional test pass %), **Decomplexity** (Halstead-Length reduction), **AST/Token Similarity** |
| **JSIMPLIFIER Corpus** (Zhou et al.) | NDSS 2026 (`arXiv:2512.14070`) | **44,421 samples** (23,212 wild malicious + 21,209 benign) spanning **20 obfuscation techniques** | Complexity reduction, unpack rate, timeout/crash rate |
| **SecBench.js** (Bhuiyan, Staicu et al.) | ICSE 2023 (`arXiv:2302.04631`) | **600 executable** server-side JS vulnerabilities with working PoCs | **Vulnerability Detection Loss (VDL)** before/after obfuscation + PoC exploit preservation |
| **SAFE-Deobs Metrics** (Herrera) | IEEE SCAM 2020 | Standardized structural complexity suite | **Halstead Length/Volume**, **Cyclomatic Complexity**, **AST Node Count**, **Max Nesting Depth**, **Unique Identifier Ratio** |
| **Scrambler** (Lee et al.) | arXiv 2026 (`arXiv:2603.03624`) | `egg`-generated Equality Expansion MBA stress tests | MBA simplification rate & witness validation time |
