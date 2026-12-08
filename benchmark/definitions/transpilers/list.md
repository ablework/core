# JavaScript & TypeScript Transpilers

## What Are Transpilers?

A **transpiler** (source-to-source compiler) translates modern ECMAScript, TypeScript, or JSX syntax into an older ECMAScript target (e.g., ES5 or ES2015) or plain JavaScript by lowering declarative language features into explicit helper functions, state machines, and property descriptors.

### Why Transpilers Matter for `ablework/core`

- Transpiled code inflates small functions into verbose boilerplate (`__awaiter`, `regeneratorRuntime.mark`, `_createClass`, `Object.defineProperty`) that obscures control flow and intent.
- Lowered `async`/`await` state machines resemble Control-Flow Flattening (`switch`/`case` loops) and must be recognized and lifted cleanly back into readable `async`/`await`, classes, enums, and JSX rather than misclassified or left unreadable.

---

## Transpiler Tools & Lowered Construct Taxonomy

### 1. Compiler / Transpiler Toolchains

| Transpiler | Typical Footprint & Helper Style | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **Babel (`@babel/preset-env`, `@babel/preset-react`)** | `_asyncToGenerator`, `regeneratorRuntime.mark`/`wrap`, `_inherits`, `_createClass`, `_classCallCheck`, `_objectSpread2`, `_defineProperty`, `React.createElement` | Web apps, Webpack/Rollup/Metro | Supported (`passes/untranspile/*`) |
| **TypeScript (`tsc`)** | `__awaiter`, `__generator`, `__extends`, `__assign`, `__rest`, `__decorate`, reverse-mapped numeric & string `enum` IIFEs | TypeScript apps & libraries | Supported (`async_await`, `es6_class`, `ts_enum`, `optional_chaining`, `nullish`, `spread_params`) |
| **SWC** | `_async_to_generator`, `_ts_generator`, `_inherits`, `_create_class`, `_define_property` | Next.js, Rspack, high-speed TS | Supported via Babel/TS structural matchers |
| **esbuild** | `__async`, `__decorateClass`, `__publicField`, `__privateGet`/`__privateSet`, classic/automatic JSX | Vite, Bun, tsup | Supported (helpers + JSX + un-es6) |
| **Sucrase** | Lightweight optional-chaining/nullish/JSX/ESM-to-CJS transforms (`_optionalChain`, `_nullishCoalesce`) | Fast dev/test pipelines | Partial (`optional_chaining`, `nullish`, `jsx`) |
| **React Compiler (`babel-plugin-react-compiler`)** | Memoization slot arrays (`$ = _c(N)`, `$[0] !== x` cache checks) | React 19+ apps | Supported (`format/rename.rs` `$cache` naming + `profiles.react`) |
| **CoffeeScript** | `__slice`, `__bind`, `__hasProp`, `__extends`, comprehension IIFEs | Legacy Node/web scripts | Benchmark Target |

### 2. Lowered Syntax Constructs (`passes/untranspile/`)

| Construct | Lowered Pattern | Target Recovered Form | `ablework/core` Pass |
|---|---|---|---|
| **`async` / `await`** | `_asyncToGenerator(function*() { ... })`, `regeneratorRuntime.mark`/`wrap`, TS `__awaiter`/`__generator` `switch (_state.label)` (incl. `try`/`catch`/`finally` sentinels) | `async function ... { await ... }` | `passes/untranspile/async_await.rs` |
| **ES6 Classes** | Constructor function + `_inherits`/`__extends` + `_createClass` / `Object.defineProperty(Proto, "m", ...)` | `class Foo extends Bar { ... }` | `passes/untranspile/es6_class.rs` |
| **TypeScript Enums** | `(function(E) { E[E["A"] = 0] = "A"; E["B"] = "b"; })(E \|\| (E = {}))` | Clean enum/const object representation | `passes/untranspile/ts_enum.rs` |
| **Optional Chaining (`?.`)** | `(_a = x) === null \|\| _a === void 0 ? void 0 : _a.y` | `x?.y` / `x?.()` | `passes/untranspile/optional_chaining.rs` |
| **Nullish Coalescing (`??`)** | `(_a = x) !== null && _a !== void 0 ? _a : fallback` | `x ?? fallback` | `passes/untranspile/nullish.rs` |
| **Spread, Rest, Default Params, Templates** | `arguments` slice loops, `x === void 0 ? def : x`, `"a".concat(b, "c")` | `(...rest)`, `(a = def)`, `` `a${b}c` `` | `passes/untranspile/spread_params.rs` |
| **JSX** | `React.createElement("div", { id: "a" }, child)` / `jsx("div", ...)` / `jsxs(...)` | `<div id="a">{child}</div>` | `passes/untranspile/jsx.rs` (under `profiles.react`) |
| **Private Fields (`#x`) & Decorators** | `WeakMap` `__classPrivateFieldGet`/`Set` helpers; `__decorate([d], C.prototype, "m", null)` | Reference / Benchmark Target | Benchmark Target |

---

## Benchmark Dimensions (Planned for Transpilers)

1. **Construct Lifting Accuracy:** Exact recovery rate across ES5/ES2015-lowered `async`/`await`, classes, enums, `?.`, `??`, and JSX.
2. **Exception & Control-Flow Soundness:** `try`/`catch`/`finally` preservation inside lifted `async`/`await` state machines.
3. **Byte & Complexity Reduction:** Line/AST node reduction vs transpiled input without semantic drift.
