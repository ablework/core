import fs from "node:fs";
import path from "node:path";
import type { SignalSummary } from "./schema";

export interface ManifestModule {
  id: string;
  path: string;
  entry: boolean;
  issues: { kind: string; detail: string }[];
}

export interface AnalyzerManifest {
  format: string;
  entry: string | null;
  totals: {
    modules: number;
    unresolved: number;
    issues: number;
    bytes_in: number;
    bytes_out: number;
  };
  modules: ManifestModule[];
}

export interface AnalyzerGraph {
  edges: {
    from: string;
    to: string | null;
    resolved: boolean;
    external: boolean;
  }[];
}

export interface DeobfuscateRunResult {
  exitCode: number;
  elapsedMs: number;
  outDir: string;
  flatPath: string;
  flatCode: string;
  manifest: AnalyzerManifest | null;
  graph: AnalyzerGraph | null;
  stderr: string;
  timedOut: boolean;
}

export function resolveAnalyzerPath(cliArg: string | undefined, benchRoot: string): string {
  if (cliArg) return path.resolve(cliArg);
  if (process.env.ANALYZER_BIN) return path.resolve(process.env.ANALYZER_BIN);
  const repoRoot = path.dirname(benchRoot);
  const debugBin = path.join(repoRoot, "target", "debug", "analyzer");
  if (fs.existsSync(debugBin)) return debugBin;
  const releaseBin = path.join(repoRoot, "target", "release", "analyzer");
  return fs.existsSync(releaseBin) ? releaseBin : debugBin;
}

export async function runDeobfuscate(
  analyzerBin: string,
  procPath: string,
  outDir: string,
  extraArgs: string[],
  timeoutMs: number,
): Promise<DeobfuscateRunResult> {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  const args = ["deobfuscate", procPath, "-o", outDir, "--flat", ...extraArgs];
  const t0 = performance.now();
  const proc = Bun.spawn([analyzerBin, ...args], {
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, NO_COLOR: "1", RAYON_NUM_THREADS: "2" },
  });

  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    proc.kill();
  }, timeoutMs);

  const [exitCode, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stderr).text(),
    new Response(proc.stdout).text(),
  ]);
  clearTimeout(timer);
  const elapsedMs = Math.round(performance.now() - t0);

  const stem = path.basename(procPath, path.extname(procPath));
  const flatPath = path.join(outDir, `${stem}.deobfuscate.js`);
  const flatCode = fs.existsSync(flatPath) ? fs.readFileSync(flatPath, "utf8") : "";

  const manifestPath = path.join(outDir, "manifest.json");
  const manifest = fs.existsSync(manifestPath)
    ? (JSON.parse(fs.readFileSync(manifestPath, "utf8")) as AnalyzerManifest)
    : null;

  const graphPath = path.join(outDir, "graph.json");
  const graph = fs.existsSync(graphPath)
    ? (JSON.parse(fs.readFileSync(graphPath, "utf8")) as AnalyzerGraph)
    : null;

  return {
    exitCode,
    elapsedMs,
    outDir,
    flatPath,
    flatCode,
    manifest,
    graph,
    stderr,
    timedOut,
  };
}

export async function runSignal(analyzerBin: string, filePath: string): Promise<SignalSummary> {
  const empty: SignalSummary = {
    obfuscation: [],
    antiAnalysis: [],
    highYieldObfuscation: [],
    security: [],
    tech: [],
  };
  if (!fs.existsSync(filePath)) return empty;

  const proc = Bun.spawn([analyzerBin, "signal", "--format", "json", filePath], {
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, NO_COLOR: "1", RAYON_NUM_THREADS: "2" },
  });
  const [exitCode, stdout] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  if (exitCode !== 0 || !stdout.trim()) return empty;

  try {
    const parsed = JSON.parse(stdout) as {
      signals?: { id: string; kind: string; high_yield?: boolean }[];
    };
    const out: SignalSummary = {
      obfuscation: [],
      antiAnalysis: [],
      highYieldObfuscation: [],
      security: [],
      tech: [],
    };
    for (const sig of parsed.signals ?? []) {
      const isObf = sig.kind === "obfuscator" || sig.kind === "obfuscation";
      const isAnti = sig.kind === "anti_analysis";
      if (isObf) out.obfuscation.push(sig.id);
      else if (isAnti) out.antiAnalysis.push(sig.id);
      else if (sig.kind === "security") out.security.push(sig.id);
      else out.tech.push(sig.id);
      if (sig.high_yield && (isObf || isAnti)) {
        out.highYieldObfuscation.push(sig.id);
      }
    }
    return out;
  } catch {
    return empty;
  }
}
