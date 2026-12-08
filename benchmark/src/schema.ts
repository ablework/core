export type BenchCategory =
  | "bundler"
  | "module-format"
  | "obfuscator"
  | "transpiler"
  | "minifier"
  | "container"
  | "evasion"
  | "threat"
  | "stacked";

export type BenchDifficulty = "trivial" | "low" | "medium" | "high" | "frontier";

export type BenchTier = "static" | "wasm-eval" | "sandbox-boa";

export type ExecMode = "stdout" | "probes" | "static-only";

export interface ToolStep {
  tool: string;
  version?: string;
  preset?: string;
  options?: Record<string, unknown>;
}

export interface BenchProvenance {
  kind: "synthetic" | "wild";
  source?: string;
  capturedAt?: string;
  sha256?: string;
  unsafeToExecute?: boolean;
}

export interface ComplexityExpectation {
  maxObfuscatedIdsOut?: number;
  expectObfuscatedIdDrop?: boolean;
}

export interface ExecProbe {
  fn: string;
  args: unknown[];
  expected?: unknown;
  expectThrows?: string;
}

export interface BenchFiles {
  /** Path to original source `.ori.js`, relative to the `.bench.ts` file (omitted for `.wild.js` samples). */
  ori?: string;
  /** Path to synthetic processed `.proc.js` input, relative to the `.bench.ts` file. */
  proc?: string;
  /** Path to in-the-wild `.wild.js` sample (no `.ori.js`), relative to the `.bench.ts` file. */
  wild?: string;
  /** Optional analyst-cleaned `.ref.js` reference for wild samples. */
  ref?: string;
  /** Filename for the recovered `.able.js` artifact written under `benchmark/out/<id>/`. */
  able?: string;
}

export interface BundlerExpectation {
  minModules?: number;
  exactModules?: number;
  minResolvedEdgeRatio?: number;
}

export interface SizeExpectation {
  expectSmallerThanProc?: boolean;
  maxRatioVsProc?: number;
}

export interface SignalExpectation {
  maxObfuscationSignalsOut?: number;
  requireObfuscationDrop?: boolean;
  preserveProcSecuritySignals?: boolean;
  expectedSecurityIds?: string[];
  expectedProcSignals?: string[];
}

export interface OutputFileExpectation {
  path: string;
  mustContain?: string | RegExp;
}

export interface BenchCase {
  id: string;
  suite?: "curated" | "families" | "corpus" | string;
  category: BenchCategory;
  pipeline: ToolStep[];
  difficulty: BenchDifficulty;
  tags: string[];
  files: BenchFiles;
  provenance?: BenchProvenance;

  tier?: BenchTier;
  analyzerArgs?: string[];
  timeoutMs?: number;
  determinismRuns?: number;

  execMode?: ExecMode;
  jsxSyntax?: boolean;
  probes?: ExecProbe[];
  mustContain?: (string | RegExp)[];
  mustNotContain?: (string | RegExp)[];
  expectedOutputFiles?: OutputFileExpectation[];
  maxIssues?: number;
  bundler?: BundlerExpectation;
  size?: SizeExpectation;
  complexity?: ComplexityExpectation;
  signals?: SignalExpectation;
}

export interface CodeComplexity {
  bytes: number;
  lines: number;
  cyclomatic: number;
  obfuscatedIdCount: number;
  halsteadLength: number;
  halsteadVolume: number;
  readableIdRatio: number;
}

export interface SignalSummary {
  obfuscation: string[];
  antiAnalysis: string[];
  highYieldObfuscation: string[];
  security: string[];
  tech: string[];
}

export interface BenchResult {
  id: string;
  suite: string;
  category: BenchCategory;
  provenanceKind: "synthetic" | "wild";
  execMode: ExecMode;
  difficulty: BenchDifficulty;
  tier: BenchTier;
  passed: boolean;
  score: number;
  elapsedMs: number;
  budgetMs: number;
  deterministic: boolean;
  parsedOk: boolean;
  execMatch: boolean;
  workflowMatch?: boolean;
  issuesCount: number;
  ablePath: string;
  complexity: {
    ori?: CodeComplexity;
    proc: CodeComplexity;
    able: CodeComplexity;
    ref?: CodeComplexity;
  };
  signals: {
    ori?: SignalSummary;
    proc: SignalSummary;
    able: SignalSummary;
  };
  bundler?: {
    modules: number;
    resolvedEdges: number;
    totalInternalEdges: number;
  };
  failures: string[];
}

/** `GOAL.md` per-file budget in milliseconds: `max(60, 60 * ceil(kb / 100))` seconds. */
export function goalBudgetMs(byteLength: number): number {
  const kb = Math.max(1, Math.ceil(byteLength / 1024));
  return Math.max(60, 60 * Math.ceil(kb / 100)) * 1000;
}

export function defineBench(spec: BenchCase): BenchCase {
  return spec;
}
