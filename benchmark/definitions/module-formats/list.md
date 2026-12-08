# JavaScript & TypeScript Module Formats

## What Are Module Formats?

A **module format** defines how a JavaScript or TypeScript file isolates its local scope, declares its dependencies (`import` / `require` / `define`), and exposes its public API (`export` / `module.exports` / global assignment) to a runtime or bundler.

### Why Module Formats Matter for `ablework/core`

- `crates/deobfuscate` must preserve both **ESM** (`export`) and **CJS** (`module.exports`/`exports.*`) export surfaces during static rewriting (`verify::snapshot`), never dropping an exported symbol.
- Unbundling (`extract/bundle.rs`, `extract/rollup.rs`) converts bundler-internal factories back into standalone modules and resolves cross-module edges (`graph.json`), while `--esm` (`extract/esm.rs`) lifts CJS/Webpack interop helpers (`__webpack_require__.r`/`.d`/`.n`, `__esModule`) into clean ES modules.

---

## 1. Standard & Runtime Module Formats

| Format | Syntax & Structural Signature | Loading & Binding Model | Ecosystem & `ablework/core` Handling |
|---|---|---|---|
| **ESM** *(ECMAScript Modules)* | `import x, { y } from "./a.js"; export const z = 1; export default fn;` + dynamic `import(...)` | Static graph + async resolution; **live read-only bindings**; top-level `await`; strict mode implicit | Standard in browsers, Node, Bun, Deno. Preserved by `verify.rs`; target output for `--esm` (`extract/esm.rs`). |
| **CJS** *(CommonJS)* | `const a = require("./a"); module.exports = { b }; exports.c = 1;` | Synchronous, imperative, conditional `require()` allowed; **value-copied exports** | Node.js default, npm packages, internal bundler factories. `Report::run` wraps/rewrites `require()` edges and lifts via `lift_cjs_esmodule`. |
| **AMD** *(Asynchronous Module Definition)* | `define("id", ["dep1", "dep2"], function(d1, d2) { return api; });` / `require(["dep"], fn)` | Asynchronous callback dependency array | RequireJS, Almond, legacy browser SPAs. Benchmark Target. |
| **CMD** *(Common Module Definition / SeaJS)* | `define(function(require, exports, module) { const d = require("./d"); module.exports = ...; });` | Lazy/on-demand `require()` inside `define` factory | SeaJS & legacy Chinese web apps. Benchmark Target. |
| **UMD** *(Universal Module Definition)* | `if (typeof define === "function" && define.amd) define(...) else if (typeof module === "object" && module.exports) ... else root.Lib = factory()` | Runtime feature-detection branching across AMD, CJS, and global `<script>` | Published CDN/npm libraries (Axios 0.x, Lodash UMD, jQuery). Partially unwrapped via `extract/esm.rs`. |
| **IIFE / Script Global** | `(function(global) { ... global.Lib = api; })(typeof window !== "undefined" ? window : this);` | Executes immediately in shared global scope using closure isolation | Plain `<script>` tags, Rollup/esbuild `format: "iife"`, malware/skimmer splices (`analysis/vendor_splice.rs`). |
| **SystemJS (`System.register`)** | `System.register(["./a"], function(_export, _context) { return { setters: [...], execute() {} }; });` | Async module registry emulating ESM live bindings on ES5/ES6 browsers | Micro-frontends, JSPM, legacy TypeScript `module: "system"`. Benchmark Target. |
| **Google Closure Modules** | `goog.provide("ns.Mod"); goog.require("ns.Dep");` or `goog.module("ns.Mod"); goog.declareModuleId(...)` | Namespace-registered or Closure-flattened dependency declarations | Google web apps & Closure Compiler projects. Benchmark Target. |
| **ES Import Maps** | `<script type="importmap">{ "imports": { "pkg": "/vendor/pkg.js" } }</script>` + `<script type="module">` | Browser-native bare-specifier resolution table for ESM | Modern zero-build browser apps & HTML inline scripts (`extract/webext.rs`). |
| **Import Attributes (`JSON` / `CSS` / `WASM`)** | `import cfg from "./cfg.json" with { type: "json" };` / WASM-ESM integration | Native typed non-JS module imports | Node, Bun, Deno, modern Chrome/Vite. Benchmark Target. |

---

## 2. Bundler- & Transpiler-Synthesized Interop Formats

| Origin | Interop Pattern / Helper Signature | Purpose | `ablework/core` Support |
|---|---|---|---|
| **Webpack / Rspack Runtime** | `r.r(exports)` (`__esModule`), `r.d(exports, { k: () => v })` (live getter), `r.n(mod)` (CJS default interop), `r.o`, `r.t`, `r.e`, `r.g` | Simulates ESM live bindings & lazy chunks over CJS module factories | Supported (`extract/bundle.rs`, `extract/esm.rs` `lift_webpack_esm`) |
| **esbuild / Bun / Rolldown** | `__commonJS((exports, module) => ...)`, `__esm(() => ...)`, `__export(target, { k: () => v })`, `__toESM(mod, isNodeMode)`, `__toCommonJS` | Lazy initialization & ESM↔CJS interop inside scope-hoisted bundles | Supported (`extract/bundle.rs` structural body-shape detection) |
| **Rollup** | `createCommonjsModule(fn)`, `getDefaultExportFromCjs`, `_interopDefaultLegacy`, `Object.freeze({ __proto__: null, ... })` | Wraps CJS dependencies and freezes ESM namespace objects inside flat scope-hoisted output | Supported (`extract/rollup.rs` SCC splitter) |
| **Metro (React Native)** | `__d(function(g, r, i, a, m, e, d) { ... }, modId, [deps])` + `__r(entryId)` | Positional runtime `(global, require, _importDefault, _importAll, module, exports, dependencyMap)` | Supported (`extract/bundle.rs`) |
| **Turbopack** | `globalThis.TURBOPACK.push([chunkId, { id: (ctx) => ... }])` with `ctx.r` / `ctx.s` / `ctx.v` / `ctx.i` / `ctx.n` | Context-object runtime replacing CJS/ESM module wrappers in Next.js | Supported (`extract/bundle.rs`) |
| **Parcel v2** | `$parcel$export(e, name, getter)`, `$parcel$require(id, dep)`, `$parcel$interopDefault(a)` | Scope-hoisted cross-module export/interop helpers | Benchmark Target |
| **Babel / TypeScript CJS-from-ESM** | `Object.defineProperty(exports, "__esModule", { value: true })`, `_interopRequireDefault`, `_interopRequireWildcard`, `__importDefault`, `__importStar`, `__exportStar` | Emits CJS files interoperable with ESM `default` and `* as ns` imports | Supported (`extract/esm.rs` `lift_cjs_esmodule`) |

---

## 3. File Extensions & Resolution Rules

| Extension / Config | Semantics |
|---|---|
| **`.mjs` / `.mts`** | Always parsed and executed as **ESM** (even if `package.json` omits `"type": "module"`). |
| **`.cjs` / `.cts`** | Always parsed and executed as **CommonJS** (even inside `"type": "module"` packages). |
| **`.js` / `.ts`** | Governed by nearest `package.json` `"type"` (`"module"` → ESM, `"commonjs"` or omitted → CJS) or bundler config. |
| **`.jsx` / `.tsx`** | JSX/TSX syntax parsed via `syntax::source_type_for_path` and transpiled/lifted under `profiles.react`. |
| **`package.json` `"exports"` / `"imports"`** | Conditional sub-path & environment resolution (`"import"`, `"require"`, `"browser"`, `"node"`, `"bun"`, `"default"`). |

---

## Benchmark Dimensions (Planned for Module Formats)

1. **Format Classification & Export Surface Parity:** `verify::snapshot` captures 100% of ESM exports and CJS `module.exports`/`exports.*` bindings without drops.
2. **CJS / Webpack → ESM Lifting (`--esm`):** Clean conversion of `__esModule`, `__webpack_require__.d`/`.r`/`.n`, and `require()` into valid `import`/`export` statements.
3. **Interop Edge Fidelity:** Correct handling of default vs namespace imports (`__toESM`, `_interopRequireDefault`), circular CJS dependencies, and UMD/AMD/CMD extraction.
