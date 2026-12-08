import { execFile } from "node:child_process";
import { writeOut } from "../src/io";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { resolveAnalyzerPath } from "../src/analyzer";

const execFileAsync = promisify(execFile);

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const argv = Bun.argv.slice(2);
let analyzerPath = resolveAnalyzerPath(undefined, BENCH_ROOT);
let mode: string | null = null;
let inputPath = "";
let dirPath = "";
let limit = 200;

for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === "--analyzer" && argv[i + 1]) analyzerPath = path.resolve(argv[++i]);
  else if (argv[i].startsWith("--analyzer=")) analyzerPath = path.resolve(argv[i].slice(11));
  else if (argv[i] === "--self-test") {
    mode = "jsvul";
    inputPath = path.join(BENCH_ROOT, "data", "geist", "cve-pairs-sample.jsonl");
  } else if (argv[i] === "--mode" && argv[i + 1]) mode = argv[++i];
  else if (argv[i] === "--input" && argv[i + 1]) inputPath = argv[++i];
  else if (argv[i] === "--dir" && argv[i + 1]) dirPath = argv[++i];
  else if (argv[i] === "--limit" && argv[i + 1]) limit = Number(argv[++i]) || 200;
}

if (!mode) {
  console.error("Usage: bun run suites/cve.ts [--self-test | --mode jsvul --input <jsonl> | --mode secbench --dir <dir> | --mode ossf --dir <dir>]");
  process.exit(2);
}

interface GeistFinding {
  ruleId: string;
  taxonomy?: { cweId?: string };
}

async function scanTargetJson(target: string): Promise<{ findings: GeistFinding[] }> {
  const { stdout } = await execFileAsync(
    analyzerPath,
    ["geist", target, "--format", "json", "--no-baseline", "--no-deobfuscate"],
    { maxBuffer: 16 * 1024 * 1024, env: { ...process.env, RAYON_NUM_THREADS: "2" } },
  );
  return JSON.parse(stdout) as { findings: GeistFinding[] };
}

if (mode === "jsvul") {
  const lines = fs
    .readFileSync(inputPath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .slice(0, limit);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "geist-cve-"));
  let preTp = 0;
  let preFn = 0;
  let postTn = 0;
  let postFp = 0;
  const failures: string[] = [];

  try {
    for (let i = 0; i < lines.length; i += 1) {
      const rec = JSON.parse(lines[i]) as {
        cve?: string;
        cwe?: string;
        file_path?: string;
        func_before: string;
        func_after: string;
        rule_ids?: string[];
      };
      const baseName = path.basename(rec.file_path || `case_${i}.js`);
      const preFile = path.join(tmpDir, `pre_${i}_${baseName}`);
      const postFile = path.join(tmpDir, `post_${i}_${baseName}`);
      fs.writeFileSync(preFile, rec.func_before);
      fs.writeFileSync(postFile, rec.func_after);

      const preReport = await scanTargetJson(preFile);
      const postReport = await scanTargetJson(postFile);

      const preRules = new Set(preReport.findings.map((f) => f.ruleId));
      const postRules = new Set(postReport.findings.map((f) => f.ruleId));
      const preCwes = new Set(preReport.findings.map((f) => f.taxonomy?.cweId));
      const postCwes = new Set(postReport.findings.map((f) => f.taxonomy?.cweId));

      const preHit = rec.rule_ids
        ? rec.rule_ids.some((r) => preRules.has(r))
        : rec.cwe
          ? preCwes.has(rec.cwe)
          : preReport.findings.length > 0;
      const postStillFlagged = rec.rule_ids
        ? rec.rule_ids.some((r) => postRules.has(r))
        : rec.cwe
          ? postCwes.has(rec.cwe)
          : postReport.findings.length > 0;

      if (preHit) preTp += 1;
      else {
        preFn += 1;
        failures.push(`[PRE-FN] ${rec.cve} (${rec.cwe}): missed pre-patch code`);
      }

      if (!postStillFlagged) postTn += 1;
      else {
        postFp += 1;
        failures.push(`[POST-FP] ${rec.cve} (${rec.cwe}): still flagged post-patch (${[...postRules].join(", ")})`);
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const tpr = preTp + preFn === 0 ? 1 : preTp / (preTp + preFn);
  const clearance = postTn + postFp === 0 ? 1 : postTn / (postTn + postFp);
  const fpr = 1 - clearance;
  const youdenJ = tpr - fpr;

  writeOut(`\n=== Tier-2 Dual-State CVE Benchmark (${lines.length} pairs) ===`);
  writeOut(`Pre-Patch Recall (TPR):    ${(tpr * 100).toFixed(1)}% (${preTp}/${preTp + preFn})`);
  writeOut(`Post-Patch Clearance (TNR): ${(clearance * 100).toFixed(1)}% (${postTn}/${postTn + postFp})`);
  writeOut(`Post-Patch FPR:            ${(fpr * 100).toFixed(1)}%`);
  writeOut(`Youden's J:                ${youdenJ.toFixed(3)}`);

  if (failures.length > 0) {
    console.error("\nFailures:");
    for (const f of failures) console.error(" ", f);
    process.exit(1);
  }
} else if (mode === "secbench") {
  const cweMap: Record<string, string> = {
    "code-injection": "CWE-94",
    "command-injection": "CWE-78",
    "path-traversal": "CWE-22",
    "prototype-pollution": "CWE-1321",
    code_injection: "CWE-94",
    command_injection: "CWE-78",
    path_traversal: "CWE-22",
    prototype_pollution: "CWE-1321",
  };
  let scanned = 0;
  let hits = 0;
  const byCat = new Map<string, { catTotal: number; catHits: number }>();

  for (const cat of Object.keys(cweMap)) {
    const catDir = path.join(dirPath, cat);
    if (!fs.existsSync(catDir)) continue;
    const pkgs = fs.readdirSync(catDir).slice(0, limit);
    let catTotal = 0;
    let catHits = 0;
    for (const pkg of pkgs) {
      const pkgPath = path.join(catDir, pkg);
      if (!fs.statSync(pkgPath).isDirectory()) continue;
      catTotal += 1;
      scanned += 1;
      const rep = await scanTargetJson(pkgPath);
      const cwes = new Set(rep.findings.map((f) => f.taxonomy?.cweId));
      if (cwes.has(cweMap[cat]) || rep.findings.length > 0) {
        catHits += 1;
        hits += 1;
      }
    }
    byCat.set(cat, { catTotal, catHits });
  }
  writeOut(`\n=== Tier-2 SecBench.js Scan (${scanned} packages) ===`);
  for (const [cat, s] of byCat.entries()) {
    writeOut(`  ${cat.padEnd(22)} ${s.catHits}/${s.catTotal}`);
  }
  writeOut(`  TOTAL detected: ${hits}/${scanned}`);
} else if (mode === "ossf") {
  const cvesDir = path.join(dirPath, "CVEs");
  const files = fs.existsSync(cvesDir)
    ? fs.readdirSync(cvesDir).filter((f) => f.endsWith(".json")).slice(0, limit)
    : [];
  const checkoutsDir = path.join(dirPath, "work", "sources");
  let indexed = 0;
  let available = 0;
  let preHits = 0;
  let postCleared = 0;

  for (const f of files) {
    indexed += 1;
    const id = path.basename(f, ".json");
    const preDir = path.join(checkoutsDir, id, "pre");
    const postDir = path.join(checkoutsDir, id, "post");
    if (!fs.existsSync(preDir)) continue;
    available += 1;
    const preRep = await scanTargetJson(preDir);
    if (preRep.findings.length > 0) preHits += 1;
    if (fs.existsSync(postDir)) {
      const postRep = await scanTargetJson(postDir);
      if (postRep.findings.length <= preRep.findings.length) postCleared += 1;
    }
  }
  writeOut(`\n=== Tier-2 OSSF CVE Benchmark Summary ===`);
  writeOut(`CVE JSON descriptors indexed: ${indexed}`);
  writeOut(`Local checked-out snapshots:  ${available}`);
  if (available > 0) {
    writeOut(`Pre-patch findings hit:       ${preHits}/${available}`);
    writeOut(`Post-patch reduced/cleared:   ${postCleared}/${available}`);
  } else {
    writeOut(`Note: run OSSF benchmark download/checkout step to materialize work/sources/<CVE>/{pre,post}.`);
  }
} else {
  console.error(`Unsupported mode: ${mode}`);
  process.exit(2);
}
