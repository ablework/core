import { execFile } from "node:child_process";
import { writeOut } from "../src/io";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { resolveAnalyzerPath } from "../src/analyzer";

const execFileAsync = promisify(execFile);

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const REPO_ROOT = path.dirname(BENCH_ROOT);
const argv = Bun.argv.slice(2);
let analyzerPath = resolveAnalyzerPath(undefined, BENCH_ROOT);
let trackFilter: string | null = null;
let jsonOut: string | null = null;
let concurrency = 2;

for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === "--analyzer" && argv[i + 1]) analyzerPath = path.resolve(argv[++i]);
  else if (argv[i].startsWith("--analyzer=")) analyzerPath = path.resolve(argv[i].slice(11));
  else if (argv[i] === "--track" && argv[i + 1]) trackFilter = argv[++i];
  else if (argv[i] === "--json" && argv[i + 1]) jsonOut = argv[++i];
  else if (argv[i] === "--concurrency" && argv[i + 1]) {
    concurrency = Math.max(1, Math.min(2, Number(argv[++i]) || 2));
  }
}

if (!fs.existsSync(analyzerPath)) {
  console.error(`geist suite: analyzer not found at ${analyzerPath}`);
  process.exit(2);
}

const tracksDir = path.join(BENCH_ROOT, "data", "geist", "tracks");
const trackFiles = fs
  .readdirSync(tracksDir)
  .filter((f) => f.endsWith(".json"))
  .sort();

interface GeistCase {
  id: string;
  track: string;
  kind: "vulnerable" | "benign";
  cwe: string;
  path?: string;
  code?: string;
  files?: Record<string, string>;
  env?: string;
  expectRules?: string[];
  forbidRules?: string[];
}

interface CaseOutcome {
  case: GeistCase;
  ok: boolean;
  outcome: "tp" | "fp" | "tn" | "fn";
  detail: string | null;
}

const allTasks: GeistCase[] = [];
for (const file of trackFiles) {
  const doc = JSON.parse(fs.readFileSync(path.join(tracksDir, file), "utf8")) as {
    track: string;
    cases: Omit<GeistCase, "track">[];
  };
  if (trackFilter && !doc.track.toLowerCase().includes(trackFilter.toLowerCase())) {
    continue;
  }
  for (const c of doc.cases) {
    allTasks.push({ track: doc.track, ...c });
  }
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "geist-tier1-"));
const results: CaseOutcome[] = [];

async function runCase(c: GeistCase): Promise<CaseOutcome> {
  const caseDir = path.join(tmpRoot, c.id);
  fs.mkdirSync(caseDir, { recursive: true });
  let target: string;
  if (c.files) {
    for (const [rel, content] of Object.entries(c.files)) {
      const dest = path.join(caseDir, rel);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, content);
    }
    target = caseDir;
  } else {
    target = path.join(caseDir, c.path || "case.js");
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, c.code ?? "");
  }

  const cliArgs = ["geist", target, "--format", "json", "--no-baseline"];
  if (c.env) cliArgs.push("--env", c.env);

  const { stdout } = await execFileAsync(analyzerPath, cliArgs, {
    cwd: REPO_ROOT,
    maxBuffer: 8 * 1024 * 1024,
    env: { ...process.env, RAYON_NUM_THREADS: "2" },
  });
  const report = JSON.parse(stdout) as { findings: { ruleId: string }[] };
  const foundRules = new Set(report.findings.map((f) => f.ruleId));

  if (c.kind === "vulnerable") {
    const missing = (c.expectRules || []).filter((r) => !foundRules.has(r));
    return {
      case: c,
      ok: missing.length === 0,
      outcome: missing.length === 0 ? "tp" : "fn",
      detail:
        missing.length === 0
          ? null
          : `[FN] ${c.id} (${c.cwe}): expected [${missing.join(", ")}], got [${[...foundRules].join(", ")}]`,
    };
  }
  const unexpected = (c.forbidRules || []).filter((r) => foundRules.has(r));
  return {
    case: c,
    ok: unexpected.length === 0,
    outcome: unexpected.length === 0 ? "tn" : "fp",
    detail:
      unexpected.length === 0
        ? null
        : `[FP] ${c.id} (${c.cwe}): unexpected [${unexpected.join(", ")}]`,
  };
}

let cursor = 0;
async function worker() {
  while (cursor < allTasks.length) {
    const idx = cursor++;
    results[idx] = await runCase(allTasks[idx]);
  }
}

await Promise.all(Array.from({ length: concurrency }, () => worker()));
fs.rmSync(tmpRoot, { recursive: true, force: true });

function computeStats(rows: CaseOutcome[]) {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  for (const r of rows) {
    if (r.outcome === "tp") tp += 1;
    else if (r.outcome === "fp") fp += 1;
    else if (r.outcome === "tn") tn += 1;
    else fn += 1;
  }
  const precision = tp + fp === 0 ? 1 : tp / (tp + fp);
  const recall = tp + fn === 0 ? 1 : tp / (tp + fn);
  const fpr = fp + tn === 0 ? 0 : fp / (fp + tn);
  const f1 = precision + recall === 0 ? 0 : (2 * precision * recall) / (precision + recall);
  const youdenJ = recall - fpr;
  const denom = Math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn));
  const mcc = denom === 0 ? (fp === 0 && fn === 0 ? 1 : 0) : (tp * tn - fp * fn) / denom;
  return { tp, fp, tn, fn, precision, recall, f1, fpr, youdenJ, mcc };
}

const byTrack = new Map<string, CaseOutcome[]>();
const byCwe = new Map<string, CaseOutcome[]>();
const failures: string[] = [];
for (const r of results) {
  const trackRows = byTrack.get(r.case.track) ?? [];
  trackRows.push(r);
  byTrack.set(r.case.track, trackRows);
  const cwe = r.case.cwe || "UNKNOWN";
  const cweRows = byCwe.get(cwe) ?? [];
  cweRows.push(r);
  byCwe.set(cwe, cweRows);
  if (r.detail) failures.push(r.detail);
}

const pct = (v: number) => `${(v * 100).toFixed(1)}%`;
const num = (v: number) => v.toFixed(3);

writeOut(`\n=== zeitgeist / geist Tier-1 Benchmark (${results.length} cases, max concurrency ${concurrency}) ===`);
writeOut("Track                                     | TP  FP  TN  FN | Prec    Recall  F1      FPR     J      MCC");
writeOut("------------------------------------------+----------------+---------------------------------------------");
for (const [track, rows] of byTrack.entries()) {
  const s = computeStats(rows);
  writeOut(
    `${track.slice(0, 41).padEnd(41)} | ${String(s.tp).padStart(2)}  ${String(s.fp).padStart(2)}  ${String(s.tn).padStart(2)}  ${String(s.fn).padStart(2)} | ${pct(s.precision).padStart(6)}  ${pct(s.recall).padStart(6)}  ${pct(s.f1).padStart(6)}  ${pct(s.fpr).padStart(6)}  ${num(s.youdenJ)}  ${num(s.mcc)}`,
  );
}
const total = computeStats(results);
writeOut("------------------------------------------+----------------+---------------------------------------------");
writeOut(
  `${"TOTAL".padEnd(41)} | ${String(total.tp).padStart(2)}  ${String(total.fp).padStart(2)}  ${String(total.tn).padStart(2)}  ${String(total.fn).padStart(2)} | ${pct(total.precision).padStart(6)}  ${pct(total.recall).padStart(6)}  ${pct(total.f1).padStart(6)}  ${pct(total.fpr).padStart(6)}  ${num(total.youdenJ)}  ${num(total.mcc)}`,
);

writeOut("\nPer-CWE Summary:");
writeOut("CWE       | TP  FP  TN  FN | Prec    Recall  FPR     YoudenJ");
writeOut("----------+----------------+----------------------------------");
for (const [cwe, rows] of [...byCwe.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
  const s = computeStats(rows);
  writeOut(
    `${cwe.padEnd(9)} | ${String(s.tp).padStart(2)}  ${String(s.fp).padStart(2)}  ${String(s.tn).padStart(2)}  ${String(s.fn).padStart(2)} | ${pct(s.precision).padStart(6)}  ${pct(s.recall).padStart(6)}  ${pct(s.fpr).padStart(6)}  ${num(s.youdenJ)}`,
  );
}

if (jsonOut) {
  fs.writeFileSync(
    jsonOut,
    JSON.stringify({ total, tracks: Object.fromEntries([...byTrack.entries()].map(([k, v]) => [k, computeStats(v)])), failures }, null, 2),
  );
}

if (failures.length > 0) {
  console.error("\nFailures:");
  for (const f of failures) console.error(" ", f);
}

if (total.recall < 0.95 || total.fpr > 0.05 || total.youdenJ < 0.9 || failures.length > 0) {
  process.exit(1);
}
