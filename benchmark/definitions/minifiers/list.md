# JavaScript Minifiers & Manglers

## What Are Minifiers?

A **minifier** compresses valid JavaScript into the fewest possible bytes without changing runtime behavior. Unlike obfuscators, minifiers do not aim to hide logic via encrypted payloads or VMs, yet aggressive compression packs dozens of statements into comma sequences, replaces `if`/`else` with nested ternaries and short-circuit `&&`/`||`, strips whitespace/parens, and renames every local symbol to single-letter names (`a`, `b`, `c`).

### Why Minifiers Matter for `ablework/core`

- Almost every production web bundle, Chrome extension, and obfuscated script is minified on top of bundling/transpilation.
- Aggressive expression packing (`a(), b(), c ? d() : e()`) defeats naive statement-level passes and degrades readability. `format/deminify.rs`, `transform/ast_mutate.rs`, `format/rename.rs`, and `format/post_codegen.rs` must unpack these cleanly while preserving `this`-binding, evaluation order, and IEEE-754 semantics (`-0`, `NaN`, `Infinity`).

---

## Minifier Tools & Compression Patterns

### 1. Minifier Toolchains

| Minifier | Distinctive Output Traits | Primary Ecosystem | `ablework/core` Support |
|---|---|---|---|
| **Terser** | Comma-sequence packing, `void 0`, `!0`/`!1`, Yoda comparisons, `for` head-commas, `typeof x < "u"`, arrow comma bodies | Webpack 4/5, Rollup, Vite | Supported (`ast_mutate`, `deminify`, `rename`, `post_codegen`) |
| **UglifyJS** | Classic ES5 minifier: `void 0`, `!0`/`!1`, IIFE wrappers, `for(;cond;)`, merged `var` lists | Legacy Node & browser libs | Supported |
| **esbuild (`--minify`)** | `!(1)`, `void 0`, `.5`/`1e3` numeric shorthand, inline helper folding, aggressive dead-var reuse | Vite, Bun, tsup | Supported (incl. `post_codegen` number restoration) |
| **SWC Minify** | Terser-compatible AST compression, comma chains, logical-to-ternary lowering | Next.js, Rspack | Supported |
| **OXC Minifier (`oxc_minifier`)** | Constant folding, statement/expression fusion, dead-branch removal | OXC/Rolldown/Vite 8+ | Supported |
| **Babel Minify (`babili`)** | ES6-aware dead-code elimination, `&&`/`?:` lowering, constant folding | Legacy Babel pipelines | Supported |
| **Google Closure Compiler** | **Simple:** Terser-like local compression. **Advanced:** whole-program inlining + property name mangling across objects | Google web apps | Simple: Supported; Advanced: Benchmark Target |

### 2. Core Minification Idioms Reversed

| Idiom | Minified Form | Recovered Readable Form | `ablework/core` Handler |
|---|---|---|---|
| **Comma Statement Packing** | `a = 1, b = 2, f(a, b);` | Separate statements `a = 1;\nb = 2;\nf(a, b);` | `format/deminify.rs` |
| **Logical / Ternary Statements** | `cond && doA();` / `c ? a() : b();` | `if (cond) { doA(); }` / `if (c) { a(); } else { b(); }` | `format/deminify.rs` |
| **Control-Flow Head Commas & `for`→`while`** | `for (i = 0, j = 1; i < n;) ...` | Unwound setup + clean `while` / split `for` loop vars | `format/deminify.rs` |
| **Arrow Comma Bodies** | `x => (y = x + 1, y * 2)` | `x => { y = x + 1; return y * 2; }` | `format/deminify.rs` |
| **Literal Shorthands** | `!0`, `!1`, `void 0`, `typeof x < "u"` | `true`, `false`, `undefined`, `typeof x !== "undefined"` | `ast_mutate.rs`, `literals.rs`, `deminify.rs` |
| **Yoda & De Morgan Negation** | `"str" === x`, `!(a === b)` | `x === "str"`, `a !== b` (IEEE-754 safe; never flips `<`/`>=` for `NaN`) | `transform/ast_mutate.rs` |
| **Indirect `this`-Free Calls** | `(0, ns.fn)(arg)` | `ns.fn(arg)` when provably `this`-free | `format/deminify.rs` |
| **Local Symbol Mangling** | `function(e, t, n)` | Evidence-based `SymbolId` renaming + Source Map v3 VLQ name restoration | `format/rename.rs`, `extract/sourcemap.rs` |
| **Pretty-Printing & Multiline Wrapping** | Single-line 100 KB line | 4-space `oxc_codegen` + Wadler–Lindig `Doc` wrapping | `format/pretty.rs`, `format/doc.rs`, `format/post_codegen.rs` |

---

## Benchmark Dimensions (Planned for Minifiers)

1. **Readability & Structural Recovery:** Reduction in comma-expressions/statement, nested ternaries, and single-letter uninformative names.
2. **Source Map Restoration:** Percentage of mangled symbols restored when inline/external `.map` is present.
3. **IEEE-754 & `this`-Binding Soundness:** Zero miscompilations on `NaN`, `-0`, `Infinity`, and `(0, obj.fn)()`.
