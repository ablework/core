# Deobfuscation fixtures

Small, hand-audited inputs for `analyzer deobfuscate`. Each fixture targets one
bundle format or one refusal rule. The recovered trees are written with:

```sh
target/debug/analyzer deobfuscate fixtures/deobfuscate/<fixture>.js -o /tmp/recovered
cd /tmp/recovered && node -e "require('./index.js')"
```

The repository root is `"type": "module"`, so a bare `.js` fixture is treated as
ESM when Node is started from the repository. The semantic harness isolates
CommonJS fixtures in a temporary directory with `"type": "commonjs"`.
`mixed-esm.js` must use module semantics instead: copy it to `.mjs` (for
example `/tmp/opencode/mixed-esm.mjs`) before checking or running it.

## Parse verification

Verified **2026-11-17** with Node **v26.13.0** using `node --check`. There are
12 fixture files: 11 parse, and `broken.js` is the single intentional parse
failure.

| Fixture | `node --check` result | Notes |
|---|---|---|
| `broken.js` | **FAIL (expected)** | `SyntaxError: Unexpected string` in the `function broken( {` signature. The analyzer must still emit a tree and a `parse` issue with original spans. |
| `browserify.js` | OK | |
| `chunk-loader.js` | OK | |
| `control-flow.js` | OK | |
| `esbuild.js` | OK | |
| `mixed-esm-helper.js` | OK | Parses under the repository's ESM package scope. It contains `export`, so it is not a CommonJS module. |
| `mixed-esm.js` | OK as `.mjs` | Copied to `/tmp/opencode/mixed-esm.mjs` and checked there. It is an ES module. |
| `mutated-array.js` | OK | |
| `nested-table.js` | OK | |
| `obfuscator-io.js` | OK | |
| `single.js` | OK | |
| `webpack.js` | OK | The fixture parses, but see the known gap: the input is not directly executable as a bundle. |

## Fixture matrix

"Loadable" means the recovered tree was run with
`node -e "require('./index.js')"` after recovery. For single-file recovery the
analyzer writes an `index.js` stub exporting `{}`; that proves the tree loads,
not that the recovered module body was executed.

| Fixture | Format / technique | Expected recovery behavior | Loadable after recovery | Known gaps |
|---|---|---|---|---|
| `webpack.js` | webpack 5-style IIFE with `__webpack_modules__` table and path-like ids. | Detects the table, splits into `src/index.js`, `src/util.js`, and `src/math.js`; rewrites the two requires to relative paths; folds `"\x68ello "`; entry is `src/index.js`; `index.js` re-exports the entry. Recovered stdout: `hello world 5`. | **Yes** — recovered tree prints `hello world 5` and exits 0. | The input itself is not a runnable bundle: its final line calls Node's bare `require("./src/index.js")`, and no `__webpack_require__` runtime is defined. Only the recovered tree executes, so the semantic harness has no original behavior to compare. |
| `browserify.js` | Browserify-style numeric module table (`[factory, dependency map]`) with an entry array `[1]`. | Detects three numeric modules and entry 1; maps them to `modules/001_module_1.js`, `modules/002_greet.js`, and `modules/003_module_3.js`; resolves `require(2)` to `./002_greet.js`; entry is `modules/001_module_1.js`. Recovered stdout: `hello browserify`. | **Yes** — prints `hello browserify` and exits 0. | Numeric ids have no path evidence, so names are ordinal (`module_1`, `greet`, `module_3`) rather than original filenames. The unused module 3 is still emitted. The dependency map alias `{ "./util": 2 }` is not needed for resolution because the entry calls `require(2)`. |
| `chunk-loader.js` | webpack-style runtime with a static table and an async chunk id map. | Detects the static table and splits `src/index.js` plus `src/static.js`; rewrites the static require; leaves the async `__webpack_require__.e(7)` call in the entry. | **No** — recovered entry throws `ReferenceError: __webpack_require__ is not defined` (exit 1). | This is the documented unresolved-chunk gap. The chunk id map is not rebuilt into the recovered tree, and `__webpack_require__.e` is not represented as a static require edge, so `unresolved.json` and `totals.unresolved` report 0 even though the recovered entry cannot run. |
| `control-flow.js` | Control-flow flattening in obfuscator.io style: literal `"0|2|1"` dispatcher in a `while`/`switch`. | Single-file fallback; branch/constant folding proves `classify(3)` and rewrites the final call to `console.log("start:middle:done:12")`; the `while`/`switch` body is preserved. `totals.unflattened` stays 0. | **Yes (load only)** via the stub `index.js`; requiring the recovered module directly prints `start:middle:done:12`, matching the original. | The unflattening pass is a stub, so the dispatcher is not actually removed and no state is guessed. Because no entry is detected, the recovered tree's `index.js` is an empty stub and does not execute the module body. |
| `esbuild.js` | esbuild-style `__commonJS` wrappers with path-like module ids. | Detects the table, strips the factory wrappers, splits into `src/index.js`, `src/util.js`, and `src/math.js`; rewrites requires to relative paths; folds `"\x68ello "`; entry is `src/index.js`. Recovered stdout: `hello world 5`. | **Yes** — the existing CLI test also loads the tree with Node and asserts `hello world 5`. | No known semantic gap for this fixture. Module order and paths are deterministic. |
| `mixed-esm-helper.js` | Standalone ES module with a named export. | Single-file fallback with no entry; the recovered module is written as `modules/001_mixed_esm_helper.js` and keeps the `export` syntax. | **Tree yes (load only)** — the stub `index.js` exports `{}`. The recovered helper is ESM syntax in a `.js` file and can be required directly on Node 26, but the stub does not load it. | No ESM-aware recovery or output mode. When `mixed-esm.js` is analyzed, this sibling helper is not discovered or copied. |
| `mixed-esm.js` | ES module with a relative import and named exports. | Parsed as a module; single-file fallback, no entry; the recovered module retains `import { greeting } from "./mixed-esm-helper.js"` and `export` declarations. | **No for behavior** — the stub `index.js` loads, but the recovered module is ESM syntax, the helper is not copied, and `require` of the recovered module fails with `ERR_MODULE_NOT_FOUND` for `./mixed-esm-helper.js`. The original prints `hello esm` when run with ESM semantics. | ESM is a known gap: recovery is CommonJS-oriented, there is no `.mjs` output, no import graph, and no helper copying. Do not run this fixture through the CommonJS semantic harness; check it as `.mjs`. |
| `mutated-array.js` | Hand-written string-array candidate whose array escapes through `words.push(...)`. | Records a `string-array` issue and refuses to fold `words`; keeps the reads and the array. The recovered module still prints `alpha delta 4` if required directly. | **Yes (load only)** via the stub `index.js`. | The refusal is intentional: folding after an escape would be unsound. The recovered code stays unsimplified. No entry is detected, so the stub tree does not execute the module. |
| `nested-table.js` | webpack-style table with nested path ids and one require with no table entry. | Splits `src/index.js` and `src/nested/deep/helper.js`; rewrites the resolved helper require; reports the unresolved `./src/nested/deep/missing.js` require (inside a function that is never called) in `unresolved.json` and as a module issue. Recovered stdout: `nested function`. | **Yes** — prints `nested function` and exits 0 because the unresolved require is never executed. | The unresolved require stays in the recovered entry and would throw if `loadOptional()` were called. The issue span is recorded in both recovered and original coordinates. |
| `obfuscator-io.js` | obfuscator.io-style string-array rotation, decoder/proxy call wrappers, and hexadecimal arithmetic. | Detects and applies one string-array rotation; folds numeric decoder arguments and hex arithmetic; records one `string-array` issue because the array is used outside numeric reads; keeps the string array and decoder scaffolding. The recovered module still prints `Hello World!` when required directly. | **Yes (load only)** via the stub `index.js`; the recovered module itself prints `Hello World!` and exits 0. | The array escapes through non-numeric reads (`_0x2cf2fb`), so the decoder cannot be fully folded away. Observed current output: 1 issue, `rotations: 1`, `bytes_out: 3212`. The CLI test's `< 100` byte and zero-issue assertions are stricter than the current pipeline output. `unflattened` is 0. |
| `single.js` | Plain CommonJS file with no module table. | Single-file fallback; no entry is detected; writes `modules/001_single.js` and an `index.js` stub exporting `{}`. The module still exports `greeting` and `describe`. | **Yes (load only)** — the stub tree exits 0 and prints nothing. Requiring the module directly exposes the exports. | There is no entry detection for a plain CommonJS file, so the harness only proves the stub loads. It cannot prove the exported functions behave correctly. |
| `broken.js` | Intentionally invalid JavaScript. | Parse failure is reported without aborting reconstruction: one module is written, `index.js` is written, and the module issue has `kind: "parse"` plus recovered `start`/`end` and original `original_start`/`original_end` ranges. | **Yes (load only)** — the stub `index.js` exports `{}` and does not require the malformed module. | The recovered module is still syntactically invalid; recovery does not repair it. The original cannot run, so this fixture is for span and fallback behavior only. Issues must carry original spans: observed `start: 161`, `end: 177`, `original_start: 161`, `original_end: 177` for the parse error (`Expected ... but found ...`). |

## Existing CLI tests

These tests live in [`crates/cli/tests/deobfuscate.rs`](../../crates/cli/tests/deobfuscate.rs).
They were not re-run while writing this fixture documentation; run
`cargo test -p cli --test deobfuscate` after changing recovery behavior.

| Test | Fixture | What it asserts | Notes |
|---|---|---|---|
| `deobfuscates_a_webpack_bundle_into_a_tree` | `webpack.js` | Exit 0 and stderr summary; manifest schema 2, `format: "bundle"`, input name, 3 modules, 0 unresolved, `entry: "src/index.js"`; three files under `src/`; rewritten relative requires; folded `"hello "`; graph with 3 nodes and 2 resolved edges; `index.js` re-export. | Structural only; it never runs the original webpack input. |
| `output_is_deterministic` | `webpack.js` | Two recovery runs produce byte-identical `manifest.json`. | Only `manifest.json` is compared, not every artifact. |
| `deobfuscates_an_esbuild_bundle_into_a_tree` | `esbuild.js` | Bundle format, entry `src/index.js`, 3 modules, paths `src/{index,math,util}.js`; no factory-wrapper text remains; when Node is available, `require("./index.js")` prints `hello world 5`. | This is the strongest existing load proof. |
| `cleanly_reconstructs_an_obfuscator_io_file` | `obfuscator-io.js` | One module, zero issues, one rotation, at least one object and accessor rewrite, `bytes_out < 100`; recovered code contains `console.log("Hello World!")` and no `_0x` identifiers. | Current observed recovery keeps the escaped string array (1 issue, 3212 bytes), so this test's size/issue expectations are stricter than current pipeline output. Re-run it before treating the fixture as a pass gate. |
| `parse_failure_still_writes_a_tree` | `broken.js` | Exit 0; one module and `index.js`; a `parse` issue exists; every issue span is ordered and inside the recovered text; original ranges are inside the fixture bytes and at least one parse range ends before EOF. | Guards the dual-span contract for issues. |
| `no_fold_keeps_escape_sequences` | `webpack.js` | With `--no-fold --no-pretty`, the util module still contains the literal `\x68ello ` escape. | Verifies folding is optional and lossless when disabled. |

## Semantic harness

`tools/semantic.mjs` compares the original program with the recovered tree:
stdout and exit status, under a 10 second per-process timeout and an isolated
CommonJS sandbox.

Defaults are `webpack.js`, `esbuild.js`, and `single.js`. At the time of writing
(2026-11-17), `esbuild.js` and `single.js` pass; `webpack.js` fails because the
original fixture is not directly runnable (see its row above). The harness
does not compare stderr, side effects, or ESM behavior, and it does not cover
fixtures that need a DOM or network. See
[`tools/README.md`](../../tools/README.md) for usage and limits.
