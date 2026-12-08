import { spawnSync } from "node:child_process";
import { writeOut } from "../src/io";
import fs from "node:fs";
import path from "node:path";
import { resolveAnalyzerPath } from "../src/analyzer";

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const argv = Bun.argv.slice(2);
let analyzerArg: string | undefined;

for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === "--analyzer" && argv[i + 1]) analyzerArg = argv[++i];
  else if (argv[i].startsWith("--analyzer=")) analyzerArg = argv[i].slice(11);
}

const analyzerBin = resolveAnalyzerPath(analyzerArg, BENCH_ROOT);

interface GateDef {
  name: string;
  script: string;
  args: string[];
}

const GATES: GateDef[] = [
  { name: "verifier", script: "suites/verifier.ts", args: [] },
  { name: "semantic", script: "suites/semantic.ts", args: ["--analyzer", analyzerBin] },
  { name: "cases", script: "src/runner.ts", args: ["--analyzer", analyzerBin] },
  { name: "geist", script: "suites/geist.ts", args: ["--analyzer", analyzerBin] },
  { name: "cve", script: "suites/cve.ts", args: ["--self-test", "--analyzer", analyzerBin] },
  { name: "noise", script: "suites/noise.ts", args: ["--analyzer", analyzerBin] },
];

const outcomes: { name: string; ok: boolean; elapsedMs: number }[] = [];

for (const gate of GATES) {
  writeOut(`\n==================== [${gate.name}] ====================`);
  const t0 = performance.now();
  const res = spawnSync(process.execPath, ["run", gate.script, ...gate.args], {
    cwd: BENCH_ROOT,
    stdio: "inherit",
    env: { ...process.env, NO_COLOR: "1" },
  });
  const elapsedMs = Math.round(performance.now() - t0);
  outcomes.push({ name: gate.name, ok: res.status === 0, elapsedMs });
}

writeOut("\n==================== [SUMMARY] ====================");
for (const o of outcomes) {
  writeOut(`${o.name.padEnd(14)} ${o.ok ? "PASS" : "FAIL"} (${o.elapsedMs}ms)`);
}

fs.mkdirSync(path.join(BENCH_ROOT, "out"), { recursive: true });
fs.writeFileSync(
  path.join(BENCH_ROOT, "out", "all-report.json"),
  `${JSON.stringify({ schema: 1, analyzer: analyzerBin, gates: outcomes }, null, 2)}\n`,
  "utf8",
);

if (outcomes.some((o) => !o.ok)) {
  process.exit(1);
}
