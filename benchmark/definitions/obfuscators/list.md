# JavaScript & TypeScript Obfuscators

## What Are Obfuscators?

A **JavaScript obfuscator** intentionally transforms readable source code into a semantically equivalent (or environment-gated) program that resists static reading, pattern matching, AST analysis, and reverse engineering. Unlike minifiers—whose primary goal is byte-size reduction—obfuscators actively inject structural complexity: character-set esolangs, self-extracting packers, string encryption, dispatcher indirection, control-flow flattening, opaque arithmetic, bytecode virtualization, and anti-analysis traps.

### Why Obfuscators Matter for `ablework/core`

- Malicious browser extensions, npm postinstall droppers, web skimmers, and commercial anti-bot payloads stack multiple obfuscators (e.g., `obfuscator.io` inside `p,a,c,k,e,r`, or `JSFuck` inside `eval`, or `SOJSON` + self-defending traps) to hide network endpoints, credential harvesting, and dynamic sinks (`eval`, `Function`, `chrome.*`).
- Per [`GOAL.md`](../../../GOAL.md), `crates/deobfuscate` uses **zero vendor-specific or site-specific hacks**—every obfuscator below is broken down into its general-purpose structural primitives and resolved inside a deterministic fixed-point pipeline.

---

## 1. Esoteric / Non-Alphanumeric & Character-Encoding Obfuscators (Esolangs)

| Obfuscator | Alphabet / Structural Signature | Mechanism | `ablework/core` Support |
|---|---|---|---|
| **JSFuck** | 6 characters: `[ ] ( ) ! +` | Encodes arbitrary JS strings and executes via `[]["filter"]["constructor"]("return eval")()(...)` or `Function(...)()` using type coercion (`![]` = `false`, `+[]` = `0`, `[][[]]+[]` = `"undefined"`) | Supported (`transform/literals`, `eval::Machine`, `passes/unpack`) |
| **Hieroglyphy** | 8 characters: `[ ] ( ) { } + !` | Precursor to JSFuck using object/array coercions (`{}+[]` = `"[object Object]"`) to synthesize characters and `Function` strings | Supported (`transform/literals`, `eval::Machine`, `passes/unpack`) |
| **JScrewIt** | 6 characters: `[ ] ( ) ! +` (with browser/Annex-B optimizations) | Uses Annex-B HTML string methods (`"".italics()`, `"".fontcolor()`) and `Function` coercion for smaller 6-char payloads than JSFuck | Supported (`eval::Machine` Annex-B HTML string wrappers + `passes/unpack`) |
| **JSFireTruck** | 8 characters + Annex-B HTML string wrappers | Variant of JScrewIt/JSFuck optimizing character lookup tables via Annex-B `String.prototype` HTML tag helpers | Supported (`eval::Machine` Annex-B HTML string wrappers) |
| **JJEncode** | `$=~[];$={___:++$,$$$$:(![]+"")[$],...}` | Encodes arbitrary JS into punctuation symbols (`$`, `_`, `+`, `~`, `[`, `]`, `(`, `)`, `!`) and executes via `$.$($.$())()` (`Function`/`eval`) | Supported (`eval::Machine`, `passes/unpack`) |
| **AAEncode** | Japanese kaomoji emoticons: `ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻ ...` | Maps digits/hex nibbles to emoticon variables (`ﾟДﾟ`, `ﾟΘﾟ`, `o^_^o`) and invokes `(ﾟДﾟ)[ﾟoﾟ](...)` (`Function` constructor) | Supported (`eval::Machine`, `passes/unpack`) |
| **Invisible Unicode / Variation Selectors (GlassWorm)** | `U+FE00..FE0F`, `U+E0100..E01EF`, `U+E0000..E007F` (Tags), `U+200B..200F` (ZWSP), Hangul fillers, PUA | Encodes binary bytes inside invisible codepoints in strings/comments, decoded via `for..of` codepoint loop + `Buffer.from`/`eval` | Supported (`passes/unicode_stego.rs`, `eval::Machine` `Buffer.from` + `for..of`) |
| **BiDi / UTS #39 Homoglyph Obfuscation** | `U+202E` (RLO), `U+2066..2069` BiDi isolates, Cyrillic/Greek confusable identifiers | Visually spoofs control flow (Trojan Source) or hides malicious identifiers behind lookalike Unicode letters | Supported (`passes/unicode_names.rs`) |
| **Hex / Octal / Unicode Escape & `fromCharCode` Encoders** | `\x61`, `\141`, `\u0061`, `\u{61}`, `String.fromCharCode(97, ...)`, `String.fromCodePoint(...)` | Replaces readable identifiers/strings with numeric escape sequences or char-code calls | Supported (`transform/literals.rs`, `eval::Machine`) |
| **`js2image`** | ASCII-art / image-silhouette JS source layout executing via `eval`/canvas/encoded blocks | Converts executable JS code into stylized ASCII or visual image shapes while retaining execution | Supported (`transform` + `eval::Machine` on underlying eval/literals) |
| **Brainfuck-in-JS / Bubble Babble** | Minimal-symbol Brainfuck interpreters (`><+-.,[]`) or phonetic Bubble Babble text strings (`xexax-...`) | Encodes JS payloads as embedded Brainfuck programs or pronounceable phonetic text decoded before `eval` | Supported (`eval::Machine` / opt-in `--allow-sandbox`) |

---

## 2. Packers & Self-Extracting Loaders

| Packer | Structural Signature | Mechanism | `ablework/core` Support |
|---|---|---|---|
| **Dean Edwards `p,a,c,k,e,r` (Base-36 / Base-62 / High-ASCII)** | `eval(function(p,a,c,k,e,r){e=function(c){...};...return p}(...))` | Substitutes base-`a` tokens back into dictionary `k.split('\|')` and passes result to `eval` | Supported (`passes/unpack.rs`, `eval::Machine`) |
| **WiseLoop JS Obfuscator (`w,i,s,e` / Wise Eval / Wise Function)** | `eval(function(w,i,s,e){...}(...))` / `;eval(function(w,i,s,e){...})` | Four-part payload slicing and character shifting decoded in an IIFE before `eval` or `Function` | Supported (`passes/unpack.rs`, `eval::Machine`) |
| **RegPack** | `for(_=...;g=/[^ -IM]+/.exec(_);)with(_.split(g))_=join(shift());eval(_)` | Compression packer using `with` + regex backreference token expansion (4 KB / JS1K demos and droppers) | Supported (`eval::Machine` `with` frames + regex `exec`/`split`/`join`) |
| **JSCrush** | Single-pass delimiter token-replacement loop + `eval` | Predecessor to RegPack replacing repeated substrings via unused ASCII delimiters | Supported (`passes/unpack.rs`, `eval::Machine`) |
| **PNG / Canvas-LSB Self-Extractors (`pnginator` / `jscrunch`)** | Embedded `<img src="data:image/png;base64,...">` or inline `Uint8Array` + `<canvas>` `getImageData` LSB bit reader + `eval` | Compresses JS into PNG pixel RGB/RGBA LSB channels and unpacks at runtime | Supported (`extract/html.rs` static PNG Canvas LSB via `extract/inflate.rs`) |
| **URLencode / Bookmarklet Encoding** | `eval(unescape('%66%75...'))` or `eval(decodeURIComponent('%...'))` | Encodes arbitrary JS via percent-encoding inside an `eval` stub (common in bookmarklets and droppers) | Supported (`transform/literals.rs`, `eval::Machine`, `passes/unpack.rs`) |
| **Caesar Plus** | Character-shifted / custom-alphabet HTML & string cipher + decoder loop + `eval` | Applies Caesar-like rotational character shifts over string/HTML payloads (tracked by `REstringer`) | Supported (`eval::Machine`, `passes/unpack.rs`) |
| **NumberEncode (`_Number`)** | Numeric literal / sequence / equation arrays (`_0123`, char-code math sequences) decoded into strings | Hides plain text and keywords inside numeric sequence arrays or arithmetic formulas (`de4js`) | Supported (`transform/literals.rs`, `passes/mba.rs`, `eval::Machine`) |
| **ArrayEncode (`Eval Array`)** | Large scrambled code-fragment array joined/indexed at runtime and passed to `eval` | Splits target script into indexed array slots and reconstructs source before `eval` (`de4js`) | Supported (`transform/arrays.rs`, `eval::Machine`, `passes/unpack.rs`) |
| **`atob` / XOR / Multi-Layer `eval` Loaders** | Nested `eval(atob(...))`, XOR loop + `String.fromCharCode` + `Function(...)()` | Multi-stage base64 or XOR string decryption fed into `eval`/`Function` | Supported (`passes/unpack.rs`, `eval::Machine`, opt-in `--allow-sandbox`) |
| **DEFLATE / Gzip Self-Extractors (`pako` / `DecompressionStream`)** | Base64/Uint8Array gzip (`1f 8b`) or zlib (`78 9c`) blob inflated before `eval` | Compresses large dropper payloads inside JS blobs | Supported (`extract/inflate.rs`, `extract/data_uri.rs`) |
| **`crypto.subtle` Encrypted Loaders** | `crypto.subtle.decrypt({ name: "AES-GCM" \| "AES-CBC", iv }, key, data)` + `TextDecoder` + `eval` | Encrypts payload with embedded/derived constant key via WebCrypto | Supported (`eval/crypto.rs` `ring` SHA-256 + AES-GCM + FIPS-197 AES-CBC) |

---

## 3. Open-Source AST & VM Obfuscators & Research Generators

| Obfuscator | Key Passes & Structural Signature | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **`javascript-obfuscator` / `obfuscator.io`** | Hex/mangled names (`_0x1a2b`, `a0_0x...`), rotated string arrays + Base64/RC4 decoders, wrapper objects, CFF `while`/`switch`, split strings, dead-code injection, self-defending `fn.toString()`, `debugger` protection | OSS & malware standard (JsDeObsBench 7 modes) | Supported (`arrays`, `calls`, `wrappers`, `cfg_unflatten`, `dead`, `antidebug`) |
| **`js-confuser` (v1 & v2)** | Low/Med/High presets: `RGF` (`Function`), `variableMasking` (rest-arg arrays), `stack`, `shuffle`, `duplicateLiteralsRemoval`, `opaquePredicates`, `dispatcher`, `globalConcealing`, `calculator` (binary switch proxies), `movedDeclarations`, `controlFlowFlattening` | Modern JS/TS apps & adversarial evasion | Supported (`passes/dispatch`, `passes/unflatten`, `passes/cfg_unflatten`, `passes/mba`, `passes/wrappers`, `eval::Machine`) |
| **`jscvm` (`al007ex/jscvm`)** | AST (Babel/Acorn) → encrypted stack-machine bytecode (Base64/encrypted) + tiny bundled JS VM interpreter + Terser | OSS JavaScript Virtual Machine Protection (JSVMP) | Supported (`passes/vm.rs` `VMHunt` + Pushan + `eval::Machine` boot-time decryption) |
| **`js-vm-obfuscator` (`kusoidev/js-vm-obfuscator`)** | Compiles JS including `async`/`await` into custom encrypted bytecode executed by embedded VM interpreter | Modern OSS JS VM obfuscation | Supported (`passes/vm.rs` + `passes/untranspile/async_await.rs`) |
| **`lightweight-js-obfuscator` (`kusoidev`)** | Semi-VM approach: bytecode-interpreted strings with randomized opcodes + opaque control-flow flattening | Lightweight OSS semi-VM protection | Supported (`passes/vm.rs`, `passes/cfg_unflatten.rs`, `analysis/smt.rs`) |
| **`js-virtualizer` (`aesthetic0001/js-virtualizer`)** | Selective function virtualization (`// @virtualize` annotation) lowering target functions to custom bytecode | Selective JSVMP research PoC | Supported (`passes/vm.rs` Pushan + Triton handler slicing) |
| **`Ruam` (`owengregson/Ruam`) / `nonsensify`** | TypeScript AST-to-bytecode VM obfuscators compiling functions into custom opcode tables & interpreter loops | Modern TS JSVMP projects | Supported (`passes/vm.rs` structural VM loop + handler slicing) |
| **`gnirts`** | Splits string literals into concatenated char arrays / `String.fromCharCode` / arithmetic expressions + computed property access | Node & browser string hiding | Supported (`transform/literals`, `calls/fold`, `eval::Machine`) |
| **`Skater JS Obfuscator`** | String encoding, hex-encoded identifiers, dead variable injection, inline wrapper calls | Legacy web/Windows JS | Supported |
| **`ThreatMetrix js-ast-flatten`** | Whole-function AST-to-CFG switch flattening (`while`/`switch` state machine) | Research & telemetry CFF | Supported (`passes/unflatten`, `passes/cfg_unflatten`, Ramsey `cfg_structurer`) |
| **`webpack-obfuscator` / `rollup-plugin-obfuscator` / `vite-plugin-javascript-obfuscator`** | Applies `javascript-obfuscator` per chunk/bundle after bundling (including module-ID namespaces `a0_0x...`) | Bundled web apps | Supported (`extract/bundle.rs` + `extract/rollup.rs` + `obfuscator.io` passes) |
| **Scrambler MBA Suite (`arXiv:2603.03624`)** | Deep linear & polynomial Mixed Boolean-Arithmetic (`Math.imul`), D-810 single-use temp chains, modular affine transforms | Research MBA hardness suite | Supported (`passes/mba.rs`, `passes/mba_egraph.rs`, SiMBA, GAMBA) |
| **Wobfuscator (IEEE S&P '22)** | Translates selected JS functions into `.wasm` modules invoked via `WebAssembly.instantiate` | Hybrid JS+WASM obfuscation | Supported (`extract/wasm.rs` + opt-in `--wasm-eval`) |

---

## 4. Regional & Online-Service Obfuscators (Malware / Scraping Ecosystem)

| Obfuscator | Structural Signature | Distinctive Traits | `ablework/core` Support |
|---|---|---|---|
| **SOJSON (`v4` / `v5` / `v6` / `v7` / `jsjiami.com`)** | `var _0x... = ['...']`, `jsjiami.com.v6`/`.v7` marker or `sojson.v4` header, `toString()` newline regex anti-format loops, split state CFF, RC4/Base64 decoder | Very common in scraping, ad-fraud, and Chinese-ecosystem extensions; infinite-loops if reformatted naively | Supported (`passes/antidebug.rs` generic `toString` newline probe + `arrays` + `calls` + `cfg_unflatten`; tested in `bench-families.mjs`) |
| **JShaman** | Local pseudo-stack arrays (`var _s = [...]`), matrix/XOR literal tables, split arithmetic, CFF switches | Commercial Chinese JS obfuscator targeting web/mini-program code | Supported (`arrays`, `eval::Machine`, `passes/mba`, `cfg_unflatten`) |
| **`obfuscator.cn` / `OB` / `freecj`** | Modified `obfuscator.io` forks with multi-decoder aliases, shuffled array prologues, `debugger` timing loops | Online API obfuscators used in browser extensions & phishing kits | Supported (`calls/fold` frequency-scored fallback + `antidebug`) |
| **MyObfuscate / JavascriptObfuscator.com (Classic)** | `var _0x... = ["\x...", ...]` escaped global string array + `eval`/plain member lookups | Legacy web-service obfuscator widespread in older exploit kits | Supported (`transform/arrays`, `transform/literals`, `accessors`) |

---

## 5. Commercial Enterprise JS Protectors

| Obfuscator | Structural Signature & Protection Stack | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **JScrambler** | Polynomial/linear MBA, hash/matrix-driven CFF, self-defending `toString()` regex traps, domain/date locks, opaque predicates, calculator/proxy objects, bytecode VM virtualization | Banking, enterprise web DRM, gaming | Supported via general primitives (`mba`/`mba_egraph`, `domain`+`oxiz` SMT, `cfg_unflatten`, `vm` Pushan, `antidebug`) |
| **PreEmptive JSDefender** | Code virtualization, math-guarded string encryption, domain/date/anti-debug locks, runtime function body unsealing (`eval`/proxy boundaries) | Enterprise web & mobile hybrid apps | Supported via general primitives (`eval::Machine`, `antidebug`, `vm`, opt-in `--allow-sandbox`) |
| **Jasob** | Aggressive identifier/member renaming, string splitting/encoding, numeric literal obfuscation | Commercial Windows/web JS | Supported (`literals`, `format/rename`) |
| **Stunnix JS-Obfuscator** | Checksummed/encoded identifier mangling, string hex/charCode encoding, numeric expression expansion (`0x... + 0x... - ...`) | Commercial/legacy web apps | Supported (`literals`, `ast_mutate`, `format/rename`) |
| **Digital.ai / Arxan (Web Protection)** | Control-flow flattening, opaque predicates, anti-tamper integrity checksums, white-box/constant hiding | Enterprise fintech & streaming apps | Supported via general CFF/SMT/MBA/antidebug primitives |
| **JScrypt / ProtectJS** | RC4/XOR payload encryption wrapped in multi-layer `eval`/`Function` + `navigator`/domain checks | Web app & paywall protection | Supported (`passes/unpack`, `eval::Machine`, opt-in `--allow-sandbox`) |
| **Obfuscator.io Pro / Commercial VM Tier** | Commercial SaaS bytecode VM compilation layered on top of standard `javascript-obfuscator` transforms | Commercial web apps | Supported via general `passes/vm.rs` (Pushan + `VMHunt`) |
| **MeowShield** | Commercial JSVMP bytecode virtualization + dynamic code generation (`eval`/`Function`) | Web, Electron, and Node.js apps | Supported via `passes/vm.rs` + opt-in `--allow-sandbox` |

---

## 6. Commercial Anti-Bot & Telemetry VM Protectors (Structural Classes)

> Per [`GOAL.md`](../../../GOAL.md), these are **test subjects, not special cases**—benchmarked purely by their general-purpose structural primitives.

| Protector Family | Structural VM & Obfuscation Architecture | `ablework/core` Primitive Countermeasures |
|---|---|---|
| **Akamai Bot Manager (`v2` / `v3`)** | Rotated/shuffled string pools, nested `switch` CFF, arithmetic state machines, nested bytecode VM, `Function.prototype.toString` & timing integrity probes | `arrays`, `cfg_unflatten`, `passes/vm.rs` (Pushan + Triton), `antidebug` |
| **PerimeterX / HUMAN Security** | XOR/Base64 decoders, runtime-synthesized `Function`/`eval`, CFF dispatchers, scope-indirected helper proxies | `eval::Machine`, `passes/wrappers`, `cfg_unflatten`, opt-in `--allow-sandbox` |
| **Cloudflare Turnstile / Challenge Platform** | Multi-stage loader + custom string/byte-array bytecode VM in flattened `while`/`switch` dispatchers + `Proxy`/stack-trace traps | `passes/vm.rs` (`VMHunt` + Pushan), `passes/cfg_structurer`, `antidebug` |
| **Kasada (`ips.js` / `p.js`)** | Custom stack/register bytecode VM with decoy instructions, heavy MBA/arithmetic noise, PoW, optional `.wasm` modules | `passes/vm.rs`, `passes/mba` + `egg`, `extract/wasm.rs` (`--wasm-eval`) |
| **DataDome** | Custom VM packing stack, registers, opcodes, and IP into a single typed-array layout + Base64/PRNG noise arrays | `passes/vm.rs` (`VMHunt` typed-array state slots + backward slicing + `mem2reg`) |
| **Shape Security / F5 Distributed Cloud** | Per-request polymorphic AST rewriting (mutating identifiers, literal encodings, CFF, and VM opcode layouts every response) | 100% semantics-driven `JSIR` SSA + `mba_egraph` + `cfg_structurer` (zero syntactic templates) |
| **Imperva / Incapsula (`reese84` / `__utmvc`)** | Hex string tables, CFF state machines, **curried-thunk / CPS functional VMs** (`op(a)(b)(k)`) | `passes/cps_vm.rs` CPS defunctionalizer + `cfg_unflatten` |
| **Castle.io (`c.js`)** | Dense constant pools, multi-layer encoding, `DataView`/typed-array serialization | `eval::Machine` (`DataView`/`ArrayBuffer` + `IndexMap`), `calls/fold`, `const_pool` |
| **Arkose Labs / ThreatMetrix / BotGuard / hCaptcha / GeeTest VMs** | Dynamic inline/async stages, custom bytecode interpreters, function-table indirect dispatch (`handlers[code[ip++]]()`), `try/catch` CFF | `passes/vm.rs` (function-table + Pushan), `cfg_unflatten` (exception edges), opt-in `--allow-sandbox` |

---

## 7. Engine Bytecode & WASM Compilation Obfuscators

| Format / Packer | Artifact Signature | `ablework/core` Support |
|---|---|---|
| **JS-to-WASM (Emscripten / Rust / AssemblyScript / Wobfuscator)** | `.wasm` binary or inline `Uint8Array`/Base64 → `WebAssembly.instantiate` | Supported (`extract/wasm.rs` `wasmparser`/`wasmprinter` + `--wasm-eval` `wasmi`) |
| **`bytenode` (V8 `.jsc`)** | Compiled V8 Ignition bytecode cache loaded via `bytenode` | Benchmark Target (binary engine bytecode) |
| **Meta Hermes (`.hbc`)** | Magic `c6 1f bc 1e`, register ISA + string/env tables (React Native) | Benchmark Target (binary engine bytecode) |
| **QuickJS (`qjsc`)** | Compiled QuickJS bytecode arrays (`qjsc` C/JS stub) | Benchmark Target (binary engine bytecode) |

---

## 8. Cross-Cutting Primitive Obfuscation Transforms

| Primitive | Description | `ablework/core` Pass / Module |
|---|---|---|
| **String Array + Rotation + Decoders** | Rotated literal pools + Base64/RC4/XOR decoder chains (`DatalogFacts` + Blueprint E partial args) | `transform/arrays.rs`, `calls/` |
| **Object & Function Wrapper Proxies** | `{ k: (a,b)=>a+b }` proxies, pure arg-reordering wrappers, split object property merges | `passes/wrappers.rs`, `passes/merge_object_assignments.rs` |
| **Control-Flow Flattening (CFF)** | `while`/`for(;;)`/`default:`/`try-catch`/XORed state dispatchers | `passes/unflatten.rs`, `passes/cfg_unflatten.rs`, `passes/cfg_structurer.rs` |
| **Mixed Boolean-Arithmetic (MBA)** | 1..4-var linear SiMBA, GAMBA polynomials, D-810 temp chains, modular affine inverses | `passes/mba.rs`, `passes/mba_egraph.rs` (`egg`) + `oxiz` Alive2 tests |
| **Opaque Predicates** | Arithmetic/mod-2/tnum/interval/congruence/BV32 tautologies & contradictions | `analysis/domain.rs`, `analysis/smt.rs`, `transform/branches.rs` |
| **JS Bytecode & CPS VMs** | Stack/register/function-table VMs + boot-time encrypted bytecode + curried CPS thunks | `passes/vm.rs`, `passes/cps_vm.rs`, opt-in `--allow-sandbox` trace synthesis |
| **Metaprogramming & Dynamic Scopes** | `Proxy` traps, `Reflect.*`, `with`, `defineProperty` getters, `Symbol.toPrimitive`, `AsyncFunction`/`GeneratorFunction` | `eval/mod.rs`, `passes/with_desugar.rs` |
| **Anti-Debug & Self-Defending** | `fn.toString()` newline regex, `debugger` timing, `outerWidth-innerWidth`, `console` getters, `Error.prepareStackTrace` | `passes/antidebug.rs` |
| **Dead Code & Unreachable Branches** | Dead locals, unreachable `if(false)` arms, post-return junk | `analysis/ssa.rs` (SCCP + ADCE), `passes/dead.rs`, `transform/branches.rs` |

---

## Reference Taxonomies & Deobfuscator Benchmarks

- **JsDeObsBench (ACM CCS '25):** Evaluates execution-verifiable deobfuscation across 7 `javascript-obfuscator` modes (compact, name obfuscation, string obfuscation, dead-code injection, CFF, debug protection, self-defending) + 4,515 real-world malicious scripts.
- **JSIMPLIFIER (NDSS '26):** Classifies 20 real-world techniques across 4 structural levels—Lexical (renaming, token substitution, indirect property access), Syntactic (`AAEncode`, `JJEncode`, `JSFuck`, unconventional constructs), Semantic (string arrays, `eval` packing, CFF, dead code), and Multi-layer / Commercial / LLM-layered.
- **Classic Decoder Matrices (`de4js`, `REstringer`, `webcrack`):** Cover `JSFuck`, `JJEncode`, `AAEncode`, Dean Edwards `p,a,c,k,e,r`, `Wise Eval`/`Wise Function`, `URLencode`, `_Number` (`NumberEncode`), `Eval Array` (`ArrayEncode`), `MyObfuscate`, `Caesar Plus`, and `Obfuscator.io`.

---

## Benchmark Dimensions (Planned for Obfuscators)

1. **Unpacking & Layer Reduction:** Recovery across every individual tool/esolang above plus stacked multi-layer combinations (`p,a,c,k,e,r` + `obfuscator.io` + `JSFuck` + CFF + MBA + VM).
2. **Functional Equivalence:** Execution match against unobfuscated test suites (JsDeObsBench + Bun + `sandbox-boa` differential oracle).
3. **Decomplexity Metrics:** AST node reduction, Cyclomatic Complexity reduction, Halstead Length reduction, and readable identifier score.
4. **Verifier & Signal Preservation:** 0 unjustified SHEFD host-sink drops and 100% security signal recovery (`bench-families.mjs`, `bench-geist.mjs`, `test-verifier.mjs`).
