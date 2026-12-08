import { execFileSync } from "node:child_process";
import { writeOut } from "../src/io";
import fs from "node:fs";
import path from "node:path";
import { resolveAnalyzerPath } from "../src/analyzer";

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const argv = Bun.argv.slice(2);
let analyzerPath = resolveAnalyzerPath(undefined, BENCH_ROOT);
const targets: string[] = [];
let maxFiles = 15;

for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === "--analyzer" && argv[i + 1]) analyzerPath = path.resolve(argv[++i]);
  else if (argv[i].startsWith("--analyzer=")) analyzerPath = path.resolve(argv[i].slice(11));
  else if (argv[i] === "--target" && argv[i + 1]) targets.push(argv[++i]);
  else if (argv[i] === "--max-files" && argv[i + 1]) maxFiles = Number(argv[++i]) || 15;
}

if (targets.length === 0) {
  targets.push(path.join(BENCH_ROOT, "cases/obfuscators/javascript-obfuscator/_shared/src"));
}

function collectFiles(dir: string): string[] {
  if (!fs.existsSync(dir)) return [];
  const stat = fs.statSync(dir);
  if (stat.isFile()) return [dir];
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (["node_modules", ".git", "target"].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectFiles(full));
    else if (
      (entry.name.endsWith(".js") || entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) &&
      !entry.name.endsWith(".human.js") &&
      !entry.name.endsWith(".d.ts")
    ) {
      if (dir.includes("twitter") && !entry.name.endsWith(".deobfuscate.js")) continue;
      out.push(full);
    }
  }
  return out.sort();
}

writeOut("\n=== Tier-4 Real-World JS Noise Floor & Latency ===");
writeOut("Corpus                   | Files |    LOC  | Ms     | Findings | Alerts/10k LOC | Top Rules");
writeOut("-------------------------+-------+---------+--------+----------+----------------+-------------------------");

for (const t of targets) {
  if (!fs.existsSync(t)) continue;
  const files = collectFiles(t).slice(0, maxFiles);
  let totalLoc = 0;
  let totalFindings = 0;
  const ruleCounts = new Map<string, number>();
  const start = performance.now();

  for (const file of files) {
    const content = fs.readFileSync(file, "utf8");
    totalLoc += content.split(/\r?\n/).length;
    const out = execFileSync(
      analyzerPath,
      ["geist", file, "--format", "json", "--no-baseline", "--no-deobfuscate"],
      { encoding: "utf8", maxBuffer: 16 * 1024 * 1024, env: { ...process.env, RAYON_NUM_THREADS: "2" } },
    );
    const rep = JSON.parse(out) as { findings: { ruleId: string }[] };
    totalFindings += rep.findings.length;
    for (const f of rep.findings) {
      ruleCounts.set(f.ruleId, (ruleCounts.get(f.ruleId) || 0) + 1);
    }
  }

  const elapsedMs = Math.round(performance.now() - start);
  const per10k = totalLoc === 0 ? 0 : (totalFindings / totalLoc) * 10000;
  const topRules = [...ruleCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3)
    .map(([r, c]) => `${r}:${c}`)
    .join(", ");

  const label = path.relative(BENCH_ROOT, t) || t;
  writeOut(
    `${label.slice(0, 24).padEnd(24)} | ${String(files.length).padStart(5)} | ${String(totalLoc).padStart(7)} | ${String(elapsedMs).padStart(6)} | ${String(totalFindings).padStart(8)} | ${per10k.toFixed(2).padStart(14)} | ${topRules || "none"}`,
  );
}
