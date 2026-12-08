# `ablework/core` Benchmark Suite (Bun + TypeScript)

Self-contained Bun + TypeScript benchmark harness for `ablework/core` (`analyzer`), built around:
- **Synthetic cases (`.ori.js` → `.proc.js` → `.able.js`):** Known ground-truth `.ori.js` source, processed `.proc.js`, and recovered `.able.js`.
- **Wild samples (`.wild.js` → `.able.js`):** Real-world captures placed under their natural `cases/<category>/` folder (no separate `cases/wild/` dir), defaulting to `static-only` and `unsafeToExecute: true`.

## Usage
```sh
cd benchmark
bun run bench                 # run all 171 curated + family + corpus + catalog + wild cases
bun run bench:all             # run every gate (verifier, semantic, 171 cases, geist, cve, noise)
bun run bench:curated         # curated starter benchmarks (webpack5, mba-linear, async-await, wild sample)
bun run bench:families        # 28 NeonBench obfuscation/recovery family cases (T1–T12)
bun run bench:corpus          # 72 javascript-obfuscator corpus cases
bun run bench:catalog         # 67 definition-catalog cases (bundlers, module-formats, transpilers, minifiers, obfuscators, containers, evasion, threats)
bun run bench:wild            # .wild.js samples (no .ori.js)
bun run bench:geist           # 150 Geist Tier-1 vulnerability cases (T01–T11, 12 CWEs)
bun run bench:cve             # Geist Tier-2 dual-state CVE self-test (or --mode jsvul/secbench/ossf)
bun run bench:noise           # Geist Tier-4 noise floor & scan latency profiler
bun run bench:semantic        # headless CJS semantic equivalence (webpack/esbuild/single)
bun run bench:verifier        # 12-case 3-layer verifier mutation gate (Recall 10/10, FPR 0/2)
bun run bench:list            # list all discovered .bench.ts cases
bun run corpus:generate       # regenerate the 72 javascript-obfuscator corpus fixtures
bun run check                 # offline Bun syntax/bundle check across src/, suites/, and scripts/
```

## Case Definition Variables (`defineBench` in `src/schema.ts`)
Each `cases/**/*.bench.ts` exports `defineBench({ ... })` with:
- **Identity:** `id`, `category`, `pipeline` (`[{ tool, version, preset, options }]`), `difficulty`, `tags`.
- **Files:** `files: { ori?, proc?, wild?, ref?, able? }` (use `ori` + `proc` for synthetic cases, or `wild: "./sample.wild.js"` inside any category directory when `.ori.js` does not exist; optional `ref` holds an analyst-cleaned reference).
- **Provenance & Safety:** `provenance?: { kind: "synthetic" | "wild", source?, capturedAt?, sha256?, unsafeToExecute? }`. `.wild.js` cases automatically infer `kind: "wild"`, `execMode: "static-only"`, and `unsafeToExecute: true` so untrusted payloads never execute on host Bun.
- **Analyzer Settings:** `tier` (`"static" | "wasm-eval" | "sandbox-boa"`), `analyzerArgs`, `timeoutMs` (defaults to `GOAL.md` budget `max(60, 60 * ceil(kb / 100))`s), `determinismRuns` (default `2`).
- **Equivalence Oracle:** `execMode` (`"stdout" | "probes" | "static-only"`) and `probes` (`[{ fn, args, expected?, expectThrows? }]`) checked across `.ori.js`, `.proc.js`, and `.able.js` (or `.proc.js` == `.able.js` + explicit `expected` when `ori` is absent).
- **Recovery & Signal Gates:** `mustContain`, `mustNotContain`, `bundler` (`minModules`, `exactModules`, `minResolvedEdgeRatio`), `size` (`expectSmallerThanProc`, `maxRatioVsProc`), `complexity` (`maxObfuscatedIdsOut`, `expectObfuscatedIdDrop`), `signals` (`maxObfuscationSignalsOut`, `requireObfuscationDrop`, `preserveProcSecuritySignals`, `expectedSecurityIds`).

## Directory Layout
- `src/` — Benchmark schema (`schema.ts`), CLI bridge (`analyzer.ts`), complexity/hash/exec oracle (`metrics.ts`), 4-layer differential verifier (`diff-trace.ts`), and case runner (`runner.ts`).
- `suites/` — Ported regression/security/equivalence suites (`verifier.ts`, `semantic.ts`, `geist.ts`, `cve.ts`, `noise.ts`, and unified `all.ts`).
- `scripts/` — Corpus maintenance helpers (`generate-corpus.ts`).
- `cases/` — Individual `.ori.js`, `.proc.<ext>` (or `.wild.js`), and `.bench.ts` cases across curated (4), `families` (28 cases), `corpus` (72 `javascript-obfuscator` cases + `_shared/` sources & configs), and `catalog` (67 definition-catalog cases, including 7 `.wild.js` samples across `threats/` and `evasion/`).
- `data/` — Benchmark datasets (`geist/tracks/*.json`, `geist/cve-pairs-sample.jsonl`).
- `out/` — Gitignored recovered `.able.js` outputs, `report.json`, and `all-report.json`.
- `definitions/` — Canonical technology taxonomies and scoring specs:
  - [`definitions/bundlers/list.md`](definitions/bundlers/list.md) — Module-table, scope-hoisting, SFE, and whole-program JS/TS bundlers
  - [`definitions/module-formats/list.md`](definitions/module-formats/list.md) — ESM, CJS, AMD, CMD, UMD, IIFE, SystemJS, Closure, and bundler interop formats
  - [`definitions/obfuscators/list.md`](definitions/obfuscators/list.md) — Obfuscator tools/families, esolangs, packers, JSVMPs, and primitive transforms
  - [`definitions/transpilers/list.md`](definitions/transpilers/list.md) — Syntax compilers (`tsc`, Babel, SWC, esbuild, React Compiler) and lowered constructs
  - [`definitions/minifiers/list.md`](definitions/minifiers/list.md) — Minifiers, manglers, expression packing, and source-map restoration
  - [`definitions/containers/list.md`](definitions/containers/list.md) — WASM hybrids, MV2/MV3 extensions, ASAR, HTML/SVG/LSB, polyglots, Bun SFE, GTM
  - [`definitions/evasion/list.md`](definitions/evasion/list.md) — Unicode stego, non-JS asset payloads, vendor splices, DNR bypass, encrypted staging
  - [`definitions/threats/list.md`](definitions/threats/list.md) — Security sink and vulnerability classes (DOM XSS, exfil, RCE, prototype pollution, drainers)
  - [`definitions/cwe/list.md`](definitions/cwe/list.md) — MITRE CWE abstractions, 2025 CWE Top 25 applicability, and `ablework/core` JS/TS CWE coverage
  - [`definitions/metrics/list.md`](definitions/metrics/list.md) — Soundness oracles, decomplexity formulas, security recall/VDL, and latency budgets
