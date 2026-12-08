# JavaScript & TypeScript Bundlers

## What Are Bundlers?

A **bundler** is a build-time tool that traverses a graph of source modules (ESM `import`/`export`, CommonJS `require`/`module.exports`, AMD `define`, TypeScript, JSX, CSS, WASM, or static assets) starting from one or more entry points and compiles them into one or more output artifacts optimized for a target runtime (browser, Node.js, Bun, Deno, edge worker, or native binary).

Core responsibilities of a bundler:
1. **Dependency Resolution & Graph Construction:** Resolve bare specifiers (`node_modules`, `exports` maps, `tsconfig` paths), relative imports, conditional exports, and dynamic `import()` boundaries.
2. **Module Wrapping or Scope Hoisting:**
   - **Module-table / runtime-loader bundlers** wrap each module in a factory function indexed by ID in an object or sparse array, plus a custom runtime loader (e.g., `__webpack_require__`, `parcelRequire`, `__d`/`__r`).
   - **Scope-hoisting bundlers** concatenate modules into a shared lexical scope, renaming colliding identifiers (`foo$1`, `foo$2`), rewriting `import`/`export` bindings directly, and reserving closures only for CJS/interop or circular dependencies.
3. **Tree-Shaking & Dead-Code Elimination (DCE):** Drop unused exports and unreachable branches before emission.
4. **Code Splitting & Chunk Loading:** Partition the graph into entry chunks, shared vendor chunks, and async lazy chunks loaded via JSONP/global chunk registries (`webpackChunk*.push`, `TURBOPACK.push`, `__vitePreload`).
5. **Cross-Format Interop & Lowering:** Bridge CJS↔ESM (`__toESM`, `__commonJS`, `__webpack_require__.n`/`.d`/`.r`), transpile TS/JSX/downlevel syntax, inline or emit source maps, and minify.

### Why Bundlers Matter for `ablework/core`

For static analysis, deobfuscation, and security triage (`crates/deobfuscate` and `crates/geist`):
- Bundling erases file boundaries and injects synthetic runtime scaffolding (`__webpack_require__`, `__commonJS`, `__esm`, `__d`), turning 100 separate source modules into a single opaque script.
- Scope-hoisted bundles flatten dozens of third-party libraries and first-party code into one top-level scope, making trojanized vendor splices (`analysis/vendor_splice.rs`) and sink provenance harder to trace.
- Accurate unbundling must recover **module boundaries**, **dependency edges (`graph.json`)**, **original/meaningful module names**, **ESM/CJS export surfaces**, and **inline/external source maps** while keeping recovered code functionally equivalent.

---

## Bundler Taxonomy & Complete List

### 1. Module-Table & Runtime-Loader Bundlers

| Bundler | Output Style & Structural Signature | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **Webpack 4 / 5** | Module table (`ObjectExpression` or sparse `ArrayExpression`) + `function r(id)` cache/call loader (`__webpack_require__`, `.d`, `.r`, `.n`, `.o`, `.t`, `.e`, `.g`); multi-chunk `(self.webpackChunk* = ...).push(...)` / `webpackJsonp`; Module Federation | Web apps, SPAs, React/Vue/Angular, extensions | Supported (`extract/bundle.rs`, `extract/chunk.rs`, `extract/esm.rs` `--esm`) |
| **Rspack** | Rust-built Webpack-compatible runtime (`__webpack_require__`, `rspackChunk*` / `webpackChunk*` `.push`) | High-speed Webpack migration | Supported via structural Webpack 4/5 & chunk `.push` detection |
| **Turbopack** | `(globalThis.TURBOPACK = ...).push([chunkId, { "[project]/...": (ctx) => ... }])` with `ctx.r`/`ctx.s`/`ctx.v`/`ctx.i`/`ctx.n` runtime helpers | Next.js 15 / 16+ | Supported (`extract/bundle.rs` `TURBOPACK.push`) |
| **Browserify** | IIFE `(function(){function r(e,n,t){...}})({1:[function(require,module,exports){...},{deps}]}, {}, [entry])` | Legacy Node-in-browser libraries & tools | Supported (`extract/bundle.rs`) |
| **Metro** | `__d(function(g, r, i, a, m, e, d) { ... }, modId, [deps])` + `__r(entryId)` | React Native, Expo | Supported (`extract/bundle.rs`) |
| **Parcel (v1 / v2)** | v1: `parcelRequire` global registry IIFE; v2: scope-hoisted chunks with `$parcel$export`, `$parcel$require`, `$parcel$interopDefault` | Zero-config web apps & extensions | Planned / Benchmark Target |
| **FuseBox** | `$fsx` / `FuseBox.pkg("pkg", files, function(___scope___){...})` | Legacy TS/JS apps | Benchmark Target |
| **SystemJS** | `System.register([deps], function(_export, _context) { return { setters: [...], execute: fn }; })` | Micro-frontends, legacy ESM polyfill | Benchmark Target |
| **RequireJS / Almond (AMD)** | `define("id", ["dep1", "dep2"], function(dep1, dep2) { ... })` / `require([...])` | Legacy modular web apps | Benchmark Target |
| **UMD (Universal Module Definition)** | Multi-target wrapper probing `typeof exports === "object" && typeof module !== "undefined"`, `typeof define === "function" && define.amd`, and `global` | Distributed npm/browser libraries | Partial (`extract/esm.rs` CJS unwrap) |

### 2. Scope-Hoisting & Native-Speed Bundlers

| Bundler | Output Style & Structural Signature | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **esbuild** | Scope-hoisted output plus `__commonJS((exports, module) => ...)`, `__esm(() => ...)`, `__export(target, getters)`, `__toESM` (or minified structural equivalents) | Go/Rust-speed apps, Vite dev deps, CLI tools | Supported (`extract/bundle.rs`, including minified body-shape matching) |
| **Rollup** | Flat scope-hoisted ESM/CJS/IIFE/UMD with `$1`/`$2` symbol disambiguation, `createCommonjsModule`, namespace objects | Libraries, Vite production core | Supported (`extract/rollup.rs` `SymbolId` dep graph + Tarjan SCC splitter) |
| **Vite** | Production builds via Rollup (or Rolldown in Vite 6/8+) with `__vitePreload` dynamic import wrapper & `<link rel="modulepreload">` | Modern frontend apps (React, Vue, Svelte, Solid) | Supported via `extract/rollup.rs` |
| **Rolldown** | Rust Rollup-compatible bundler with scope-hoisted ESM + `__commonJS` / `__esm` / `__export` interop helpers | Next-gen Vite, OXC ecosystem | Supported via Rollup SCC + esbuild-style CJS/ESM helpers |
| **Bun Bundler (`bun build`)** | Scope-hoisted ESM/CJS/IIFE bundles with `__commonJS` / `__esm` / `__export` / `__toESM` helpers + code-split chunks | Bun apps, full-stack TS, server CLIs | Supported via structural `__commonJS`/`__esm` & Rollup SCC |
| **SWC Bundler (`spack`)** | Scope-hoisted / helper-wrapped bundles from `swc_bundler` | Rust/SWC toolchains | Benchmark Target |
| **Farm** | Rust Vite-compatible bundler with `farm_modules` / `__farm_module_system__` partial-bundling runtime | Modern web apps (Vite ecosystem) | Benchmark Target |
| **Mako** | Ant Group Rust bundler emitting Webpack-style module tables and chunk loaders | Enterprise React / Umi apps | Benchmark Target |
| **tsup / tsdown / unbuild / Microbundle** | Zero-config TypeScript library meta-bundlers wrapping esbuild (`tsup`), Rolldown (`tsdown`), or Rollup (`unbuild`, `microbundle`) | TypeScript npm packages | Supported via underlying esbuild / Rollup / Rolldown extractors |

### 3. Single-File Executables (SFE) & Container Packagers

| Bundler / Packager | Output Style & Structural Signature | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **Bun SFE (`bun build --compile`)** | Native ELF/Mach-O/PE binary containing trailing `\n---- Bun! ----\n` + `Offsets` + `StandaloneModuleGraph` of JS/TS modules & sourcemaps | Compiled Bun CLI/server binaries | Supported (`extract/bun.rs` `extract_bun_sfe`) |
| **Node.js SEA (Single Executable)** | Native Node binary with `NODE_SEA_BLOB` Postject ELF/PE/Mach-O resource containing serialized V8 code cache + main script | Native Node CLI apps | Benchmark Target |
| **`pkg` / `nexe`** | Legacy Node SFE packagers embedding a virtual snapshot filesystem in binary tail/resources | Legacy Node binaries | Benchmark Target |
| **Deno `deno compile`** | Native Deno binary embedding an `ESZIP` archive (`d3n0l4nd` trailer / eszip module graph) | Compiled Deno binaries | Benchmark Target |
| **Google Tag Manager (`gtm.js`)** | Container payload with `__macro`, `__tag`, `__predicates`, `__rules` resource tables | Web analytics & tag containers | Supported (`extract/gtm.rs` `extract_gtm_container`) |
| **Browser Extensions (CRX2 / CRX3 / XPI)** | Signed ZIP/CRX/XPI container with `manifest.json`, background/content/offscreen/sandbox scripts, DNR JSON rules, HTML inline scripts, WASM/stego assets | Chrome, Edge, Firefox extensions | Supported (`extract/zip.rs`, `extract/webext.rs`) |
| **Electron ASAR** | `asar` binary archive header JSON + concatenated app JS/CJS/ESM files | Desktop Electron apps | Supported (`crates/ext` / `crates/geist` Electron graph) |

### 4. Whole-Program Optimizers & Legacy Concatenators

| Tool | Output Style & Structural Signature | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **Google Closure Compiler** | `ADVANCED_OPTIMIZATIONS` whole-program cross-module inlining, dead-property elimination, property renaming, `goog.provide`/`goog.module` flattening | Google web apps, legacy enterprise JS | Benchmark Target (hardest whole-program boundary case) |
| **Snowpack / WMR / Brunch / StealJS** | Unbundled dev-proxy or legacy AMD/concatenated module wrappers | Historical ESM / web tooling | Reference only |

---

## Benchmark Dimensions (Planned for Bundlers)

Each bundler fixture added under `benchmark/` will be scored across:
1. **Detection & Format Classification:** Accurate identification (`Bundle` vs `SingleFile`, bundler family, entry point).
2. **Module Recovery Rate:** Recovered module count vs ground-truth source module count.
3. **Dependency Edge Resolution:** Resolved vs unresolved internal `require`/`import` edges in `graph.json`.
4. **Export & Semantic Preservation:** Exact ESM/CJS export surface parity + Bun runtime execution equivalence between original bundle and recovered tree.
5. **Minified & Split-Chunk Resilience:** Performance with mangled runtime helpers (`(e, t, n)`), sparse arrays, multi-chunk `.push(...)`, and inline/external source maps.
6. **Throughput & Determinism:** Latency vs `GOAL.md` budget (`max(60, 60 * ceil(kb / 100))` s) and byte-identical repeatability across runs.
