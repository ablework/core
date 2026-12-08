import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveAnalyzerPath } from "../src/analyzer";

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const REPO_ROOT = path.dirname(BENCH_ROOT);
const JS_RUNTIME = Bun.which("node") ?? process.execPath;
const DEFAULT_FIXTURES = ["webpack.js", "esbuild.js", "single.js"].map((name) =>
  path.join(REPO_ROOT, "fixtures", "deobfuscate", name),
);
const TIMEOUT_MS = 10_000;
const MAX_BUFFER = 16 * 1024 * 1024;

interface CliOptions {
  analyzer: string;
  fixtures: string[];
  out: string | null;
}

interface ExecResult {
  stdout: string;
  stderr: string;
  status: number | null;
  signal: NodeJS.Signals | null;
  timedOut: boolean;
  error: Error | null;
}

function usage(): string {
  return `Usage: bun run suites/semantic.ts [--analyzer <path>] [--fixture <path>] [--out <dir>]

Options:
  --analyzer <path>  Analyzer binary (default: ../target/debug/analyzer)
  --fixture <path>   Fixture to check; repeatable (default: webpack.js, esbuild.js, single.js)
  --out <dir>        Keep recovered trees under <dir> instead of a temp directory
  -h, --help         Show this help`;
}

function fail(message: string, code = 2): never {
  process.stderr.write(`semantic: ${message}\n`);
  process.exit(code);
}

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {
    analyzer: resolveAnalyzerPath(undefined, BENCH_ROOT),
    fixtures: [],
    out: null,
  };

  const set = (name: string, value: string) => {
    if (!value) fail(`empty value for --${name}\n\n${usage()}`);
    if (name === "analyzer") options.analyzer = path.resolve(value);
    else if (name === "fixture") options.fixtures.push(path.resolve(value));
    else options.out = path.resolve(value);
  };

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "-h" || arg === "--help") {
      process.stdout.write(`${usage()}\n`);
      process.exit(0);
    }
    if (arg === "--analyzer" || arg === "--fixture" || arg === "--out") {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith("--")) {
        fail(`missing value for ${arg}\n\n${usage()}`);
      }
      index += 1;
      set(arg.slice(2), value);
      continue;
    }
    const inline = /^--(analyzer|fixture|out)=(.*)$/.exec(arg);
    if (inline) {
      set(inline[1], inline[2]);
      continue;
    }
    fail(`unknown argument: ${arg}\n\n${usage()}`);
  }

  if (options.fixtures.length === 0) options.fixtures = DEFAULT_FIXTURES;
  return options;
}

function run(command: string, args: string[], cwd: string): ExecResult {
  const result = spawnSync(command, args, {
    cwd,
    encoding: "utf8",
    timeout: TIMEOUT_MS,
    killSignal: "SIGKILL",
    maxBuffer: MAX_BUFFER,
    env: { ...process.env, NO_COLOR: "1", RAYON_NUM_THREADS: "2" },
  });
  const errCode = (result.error as NodeJS.ErrnoException | undefined)?.code;
  return {
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    status: result.status,
    signal: result.signal,
    timedOut: errCode === "ETIMEDOUT",
    error: result.error ?? null,
  };
}

function summary(result: ExecResult): string {
  if (result.timedOut) return `timeout after ${TIMEOUT_MS / 1000}s`;
  if (result.error) return result.error.message;
  if (result.status === null) return `signal ${result.signal ?? "unknown"}`;
  return `exit ${result.status}`;
}

function excerpt(text: string, limit = 400): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > limit ? `${flat.slice(0, limit)}...` : flat;
}

function detail(label: string, result: ExecResult): string {
  const stdout = excerpt(result.stdout);
  const stderr = excerpt(result.stderr);
  const parts = [`${label}: ${summary(result)}`];
  if (stdout) parts.push(`stdout="${stdout}"`);
  if (stderr) parts.push(`stderr="${stderr}"`);
  return `  ${parts.join(" ")}`;
}

function checkFixture(
  fixture: string,
  name: string,
  outDir: string,
  originalDir: string,
  analyzer: string,
) {
  const problems: string[] = [];
  const originalBytes = { value: 0 };
  const recoveredBytes = { value: 0 };

  if (!fs.existsSync(fixture)) {
    problems.push(`fixture not found: ${fixture}`);
    return { problems, originalBytes, recoveredBytes };
  }

  const originalPath = path.join(originalDir, name);
  fs.copyFileSync(fixture, originalPath);
  if (path.extname(name).toLowerCase() !== ".mjs") {
    fs.writeFileSync(path.join(originalDir, "package.json"), '{"type":"commonjs"}\n');
  }
  const original = run(JS_RUNTIME, [originalPath], originalDir);
  originalBytes.value = Buffer.byteLength(original.stdout, "utf8");

  const analyzed = run(analyzer, ["deobfuscate", fixture, "-o", outDir], REPO_ROOT);
  const index = path.join(outDir, "index.js");
  let recovered: ExecResult | null = null;
  if (analyzed.status === 0 && !analyzed.timedOut && !analyzed.error && fs.existsSync(index)) {
    fs.writeFileSync(path.join(outDir, "package.json"), '{"type":"commonjs"}\n');
    recovered = run(JS_RUNTIME, ["-e", "require('./index.js')"], outDir);
    recoveredBytes.value = Buffer.byteLength(recovered.stdout, "utf8");
  }

  if (analyzed.timedOut || analyzed.error || analyzed.status !== 0) {
    problems.push(detail("analyzer", analyzed));
  } else if (!fs.existsSync(index)) {
    problems.push(`analyzer did not write ${index}`);
  }

  if (problems.length === 0 && recovered) {
    if (original.timedOut || original.error) {
      problems.push(detail("original", original));
    }
    if (recovered.timedOut || recovered.error) {
      problems.push(detail("recovered", recovered));
    }
    if (problems.length === 0) {
      if (original.status !== recovered.status) {
        problems.push(
          `exit status differs: original=${original.status} recovered=${recovered.status}`,
        );
      }
      if (original.stdout !== recovered.stdout) {
        problems.push(
          `stdout differs: original="${excerpt(original.stdout)}" ` +
            `recovered="${excerpt(recovered.stdout)}"`,
        );
      }
    }
    if (problems.length !== 0) {
      problems.push(detail("original", original));
      problems.push(detail("recovered", recovered));
    }
  }

  return { problems, originalBytes, recoveredBytes };
}

function main(): void {
  const options = parseArgs(Bun.argv.slice(2));

  if (!fs.existsSync(options.analyzer)) {
    fail(`analyzer not found: ${options.analyzer}\nbuild it with: cargo build -p cli`, 1);
  }

  const tempBase = fs.mkdtempSync(path.join(os.tmpdir(), "analyzer-semantic-"));
  let failures = 0;

  try {
    for (const [index, fixture] of options.fixtures.entries()) {
      const name = path.basename(fixture);
      const stem = name.replace(/\.[^.]+$/, "");
      const prefix = `${String(index + 1).padStart(2, "0")}-${stem}`;

      const outDir = options.out
        ? path.join(options.out, prefix)
        : path.join(tempBase, "recovered", prefix);
      if (options.out) fs.rmSync(outDir, { recursive: true, force: true });
      fs.mkdirSync(outDir, { recursive: true });

      const originalDir = path.join(tempBase, "original", prefix);
      fs.mkdirSync(originalDir, { recursive: true });

      const { problems, originalBytes, recoveredBytes } = checkFixture(
        fixture,
        name,
        outDir,
        originalDir,
        options.analyzer,
      );

      if (problems.length === 0) {
        process.stdout.write(`PASS ${name} ${originalBytes.value} ${recoveredBytes.value}\n`);
      } else {
        failures += 1;
        process.stdout.write(`FAIL ${name} ${originalBytes.value} ${recoveredBytes.value}\n`);
        for (const problem of problems) process.stderr.write(`${problem}\n`);
      }
    }
  } finally {
    fs.rmSync(tempBase, { recursive: true, force: true });
  }

  if (failures > 0) {
    process.stderr.write(`semantic: ${failures} of ${options.fixtures.length} fixture(s) failed\n`);
    process.exitCode = 1;
  }
}

main();
