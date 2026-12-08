# Benchmark Metrics & Evaluation Oracles

## What Are Benchmark Metrics?

**Benchmark metrics** are the quantitative, reproducible measurements and automated oracles used to grade `ablework/core` across all technology definitions (`bundlers`, `obfuscators`, `transpilers`, `minifiers`, `containers`, `evasion`, `threats`). Every metric must be computable locally in pure Rust or Bun/TypeScript with deterministic results.

### Why Standardized Metrics Matter

- Obfuscation transformations are easy to overfit unless evaluated across four independent axes simultaneously: **soundness**, **decomplexity**, **threat-detection recovery**, and **resource efficiency**.
- Metrics enforce `GOAL.md` invariants automatically (zero silent semantic drift, strict per-file time budgets, byte-identical determinism).

---

## Metric Taxonomy & Definitions

### 1. Soundness & Semantic Correctness Oracles

| Metric / Oracle | Definition & Formula | Pass Criterion |
|---|---|---|
| **Parse Preservation Rate** | Fraction of deobfuscated output modules that parse with zero OXC syntax/fatal errors | `100.0%` |
| **Unresolved Symbol Delta** | Newly introduced free/unresolved identifiers (`after.unresolved - before.unresolved`) via `verify::snapshot` | `0` new dangling references |
| **Export Surface Parity** | Exact preservation of ESM `export` and CJS `module.exports`/`exports.*` bindings | `100.0%` match |
| **SHEFD Host-Sink Preservation** | Live host/side-effect sinks preserved unless justified by explicit `EditReason` (`AntiDebug`, `UnreachableDead`, `CffScaffold`) | `0` unjustified drops |
| **Differential Execution Match** | Comparison of `(return_value, exception_tag, console_log, host_accesses)` between original and recovered JS in Bun and/or opt-in `boa_engine` sandbox across AST-constant + corner seeds | `100%` match on executable suites |
| **IEEE-754 & `ToInt32` Soundness** | Formal `oxiz` `QF_BV` / `QF_FP` + 28-corner verification (`-0.0`, `NaN`, `±Infinity`, `2^53`) | `0` unsound float or BV32 rewrites |
| **Byte-Identical Determinism** | `sha256(run_1) == sha256(run_2)` for all recovered files, `manifest.json`, and `graph.json` | `100%` identical |

### 2. Decomplexity & Readability Metrics

| Metric | Definition | Target Direction |
|---|---|---|
| **AST Node Reduction ($\Delta_{\text{AST}}$)** | $1 - (\text{nodes}_{\text{out}} / \text{nodes}_{\text{in}})$ over OXC AST | Higher reduction on obfuscated code |
| **Cyclomatic Complexity Reduction ($\Delta_{\text{CC}}$)** | Reduction in branch/switch/loop decision points ($1 + \text{decisions}$) | Collapse CFF & dead branches |
| **Halstead Length & Volume** | $N = N_1 + N_2$ (operators + operands) and $V = N \cdot \log_2(\eta_1 + \eta_2)$ | Significant reduction on MBA/VM/packed inputs |
| **Byte Compression / Readability Ratio** | Output bytes vs input bytes (accounting for 4-space pretty printing) | Smaller than obfuscated input (`GOAL.md`) |
| **Identifier Readability Score** | Fraction of non-mangled, semantic/source-mapped identifiers vs `_0x*` / 1-char names | Higher after `format::rename` |
| **Module & Edge Recovery Rate** | `recovered_modules / expected_modules` and `resolved_edges / expected_edges` (for bundlers) | `>= 95%` on supported bundlers |

### 3. Security Detection Metrics (`geist` / `signal` / `rules`)

| Metric | Definition | Target |
|---|---|---|
| **Precision** | $\text{TP} / (\text{TP} + \text{FP})$ | `~100%` (`0.0%` FPR on benign corpus) |
| **Recall** | $\text{TP} / (\text{TP} + \text{FN})$ | Maximize true-positive malware/vuln recall |
| **Vulnerability Detection Loss (VDL)** | $1 - (\text{Recall}_{\text{obfuscated+deobf}} / \text{Recall}_{\text{plain}})$ | Near `0%` loss after `deobfuscate` |

### 4. Performance & Resource Budget Metrics

| Metric | Definition | Budget (`GOAL.md`) |
|---|---|---|
| **Per-File Wall Time** | End-to-end `analyzer` runtime per fixture | $\le \max(60,\ 60 \cdot \lceil \text{KB} / 100 \rceil)\text{ s}$ |
| **Throughput** | Lines/sec and KB/sec (e.g., 50k-line `tests/scale.rs` bundle) | No release-to-release regression |
| **Peak Memory (RSS)** | Maximum resident set size during `analyzer` execution | Bounded on low-RAM environments |
