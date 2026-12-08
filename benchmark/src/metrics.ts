import fs from "node:fs";
import path from "node:path";
import type { CodeComplexity, ExecMode, ExecProbe } from "./schema";

export function sha256Text(text: string): string {
  const hasher = new Bun.CryptoHasher("sha256");
  hasher.update(text);
  return hasher.digest("hex");
}

export function hashDirRecursive(rootDir: string): string {
  const entries: string[] = [];
  function walk(dir: string) {
    for (const item of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, item.name);
      const rel = path.relative(rootDir, full).replaceAll("\\", "/");
      if (item.isDirectory()) {
        entries.push(`D:${rel}`);
        walk(full);
      } else if (item.isFile()) {
        const bytes = fs.readFileSync(full);
        const h = new Bun.CryptoHasher("sha256").update(bytes).digest("hex");
        entries.push(`F:${rel}:${h}`);
      }
    }
  }
  if (fs.existsSync(rootDir)) walk(rootDir);
  return sha256Text(entries.join("\n"));
}

export function estimateComplexity(source: string): CodeComplexity {
  const bytes = Buffer.byteLength(source, "utf8");
  const lines = source.length === 0 ? 0 : source.split(/\r?\n/).length;
  const branches = source.match(/\b(if|else\s+if|for|while|do|case|catch)\b|\?\s*[^:]*:|&&|\|\|/g) ?? [];
  const obfIds = source.match(/\b[a-zA-Z0-9_]*_0x[0-9a-fA-F]+\b/g) ?? [];
  const ops = source.match(/===|!==|==|!=|<=|>=|&&|\|\||=>|\+\+|--|[+\-*/%&|^~!<>?:=;,.()[\]{}]/g) ?? [];
  const operands = source.match(/\b[A-Za-z_$][A-Za-z0-9_$]*\b|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b\d+(?:\.\d+)?\b/g) ?? [];
  const halsteadLength = ops.length + operands.length;
  const vocab = Math.max(2, new Set(ops).size + new Set(operands).size);
  const halsteadVolume = halsteadLength === 0 ? 0 : Math.round(halsteadLength * Math.log2(vocab));
  const ids = source.match(/\b[A-Za-z_$][A-Za-z0-9_$]*\b/g) ?? [];
  const readableIds = ids.filter((id) => id.length > 1 && !/_0x[0-9a-fA-F]+/.test(id));
  const readableIdRatio = ids.length === 0 ? 1 : Math.round((readableIds.length / ids.length) * 1000) / 1000;
  return {
    bytes,
    lines,
    cyclomatic: 1 + branches.length,
    obfuscatedIdCount: obfIds.length,
    halsteadLength,
    halsteadVolume,
    readableIdRatio,
  };
}

export interface ExecOracleResult {
  matched: boolean;
  oriParsed: boolean;
  ableParsed: boolean;
  detail: string;
}

const JS_RUNTIME = Bun.which("node") ?? process.execPath;

async function runBunFile(filePath: string, timeoutMs = 15_000): Promise<{ ok: boolean; stdout: string; err: string }> {
  const proc = Bun.spawn([JS_RUNTIME, filePath], {
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, NO_COLOR: "1" },
  });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    proc.kill();
  }, timeoutMs);
  const [exitCode, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  clearTimeout(timer);
  return {
    ok: !timedOut && exitCode === 0,
    stdout: stdout.replace(/\r\n/g, "\n").trim(),
    err: timedOut ? "TIMEOUT" : stderr.trim(),
  };
}

async function runBunScript(code: string, timeoutMs = 15_000): Promise<{ ok: boolean; stdout: string; err: string }> {
  const proc = Bun.spawn([JS_RUNTIME, "-e", code], {
    stdout: "pipe",
    stderr: "pipe",
    env: { ...process.env, NO_COLOR: "1" },
  });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    proc.kill();
  }, timeoutMs);
  const [exitCode, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  clearTimeout(timer);
  return {
    ok: !timedOut && exitCode === 0,
    stdout: stdout.replace(/\r\n/g, "\n").trim(),
    err: timedOut ? "TIMEOUT" : stderr.trim(),
  };
}

async function checkSyntax(code: string, jsx = false): Promise<boolean> {
  try {
    // Parse check in Bun's JS/JSX parser without executing top-level code.
    new Bun.Transpiler({ loader: jsx ? "jsx" : "js" }).transformSync(code);
    return true;
  } catch {
    return false;
  }
}

function buildProbeHarness(source: string, probes: ExecProbe[]): string {
  const serializedProbes = JSON.stringify(probes);
  return `${source}
;(() => {
  const __probes = ${serializedProbes};
  function __fmt(v) {
    if (typeof v === "number") {
      if (Object.is(v, -0)) return "-0";
      if (Number.isNaN(v)) return "NaN";
      return String(v);
    }
    if (v === undefined) return "undefined";
    return JSON.stringify(v);
  }
  const __out = [];
  for (const p of __probes) {
    try {
      const fn = eval(p.fn);
      const res = fn(...p.args);
      __out.push({ ok: true, val: __fmt(res) });
    } catch (e) {
      __out.push({ ok: false, err: e && e.name ? String(e.name) : String(e) });
    }
  }
  console.log("__PROBES__=" + JSON.stringify(__out));
})();`;
}

function formatExpectedValue(v: unknown): string {
  if (typeof v === "number") {
    if (Object.is(v, -0)) return "-0";
    if (Number.isNaN(v)) return "NaN";
    return String(v);
  }
  if (v === undefined) return "undefined";
  return JSON.stringify(v);
}

interface ProbeOutputEntry {
  ok: boolean;
  val?: string;
  err?: string;
}

function checkProbeExpectations(stdout: string, probes: ExecProbe[]): string | null {
  const needsCheck = probes.some((p) => p.expected !== undefined || p.expectThrows !== undefined);
  if (!needsCheck) return null;
  const line = stdout.split("\n").find((l) => l.startsWith("__PROBES__="));
  if (!line) return "missing __PROBES__= marker in probe output";
  let parsed: ProbeOutputEntry[];
  try {
    parsed = JSON.parse(line.slice("__PROBES__=".length)) as ProbeOutputEntry[];
  } catch {
    return "invalid __PROBES__= JSON output";
  }
  for (let i = 0; i < probes.length; i += 1) {
    const p = probes[i];
    const got = parsed[i];
    if (!got) return `missing probe result #${i} (${p.fn})`;
    if (p.expectThrows !== undefined) {
      if (got.ok || got.err !== p.expectThrows) {
        return `probe #${i} (${p.fn}) expected throw ${p.expectThrows}, got ${got.ok ? got.val : got.err}`;
      }
    } else if (p.expected !== undefined) {
      const want = formatExpectedValue(p.expected);
      if (!got.ok || got.val !== want) {
        return `probe #${i} (${p.fn}) expected ${want}, got ${got.ok ? got.val : `throw:${got.err}`}`;
      }
    }
  }
  return null;
}

export interface ExecOracleFileHints {
  oriFilePath?: string;
  procFilePath?: string;
  ableEntryFile?: string;
  ableFilePath?: string;
  ableModuleFiles?: string[];
}

export async function runExecOracle(
  oriCode: string | undefined,
  procCode: string,
  ableCode: string,
  mode: ExecMode,
  probes: ExecProbe[] = [],
  files: ExecOracleFileHints = {},
  unsafeToExecute = false,
  jsxSyntax = false,
): Promise<ExecOracleResult> {
  const oriParsed = oriCode !== undefined ? await checkSyntax(oriCode, jsxSyntax) : true;
  let ableParsed = ableCode.length > 0 && (await checkSyntax(ableCode, jsxSyntax));
  if (files.ableModuleFiles && files.ableModuleFiles.length > 0) {
    ableParsed = true;
    for (const modFile of files.ableModuleFiles) {
      const modSrc = fs.readFileSync(modFile, "utf8");
      if (modSrc.length === 0 || !(await checkSyntax(modSrc, jsxSyntax))) {
        ableParsed = false;
        break;
      }
    }
  }
  if (!ableParsed) {
    return { matched: false, oriParsed, ableParsed, detail: "recovered .able.js failed JS syntax parse" };
  }
  if (unsafeToExecute && mode !== "static-only") {
    return { matched: false, oriParsed, ableParsed, detail: "refused to execute sample marked unsafeToExecute" };
  }
  if (mode === "static-only") {
    return { matched: true, oriParsed, ableParsed, detail: "static-only" };
  }

  const runAbleStdout = () => {
    const target = files.ableEntryFile ?? files.ableFilePath;
    return target ? runBunFile(target) : runBunScript(ableCode);
  };
  const runProcStdout = () =>
    files.procFilePath ? runBunFile(files.procFilePath) : runBunScript(procCode);
  const runOriStdout = () =>
    files.oriFilePath ? runBunFile(files.oriFilePath) : runBunScript(oriCode ?? "");

  if (mode === "stdout") {
    if (oriCode === undefined) {
      const [rProc, rAble] = await Promise.all([runProcStdout(), runAbleStdout()]);
      if (!rProc.ok || !rAble.ok) {
        return {
          matched: false,
          oriParsed,
          ableParsed,
          detail: `execution failed (proc=${rProc.ok}:${rProc.err}, able=${rAble.ok}:${rAble.err})`,
        };
      }
      const ok = rProc.stdout === rAble.stdout;
      return {
        matched: ok,
        oriParsed,
        ableParsed,
        detail: ok
          ? `proc==able stdout (${JSON.stringify(rAble.stdout)})`
          : `stdout mismatch: proc=${JSON.stringify(rProc.stdout)} able=${JSON.stringify(rAble.stdout)}`,
      };
    }
    const [rOri, rProc, rAble] = await Promise.all([runOriStdout(), runProcStdout(), runAbleStdout()]);
    if (!rOri.ok || !rProc.ok || !rAble.ok) {
      return {
        matched: false,
        oriParsed,
        ableParsed,
        detail: `execution failed (ori=${rOri.ok}:${rOri.err}, proc=${rProc.ok}:${rProc.err}, able=${rAble.ok}:${rAble.err})`,
      };
    }
    const ok = rOri.stdout === rProc.stdout && rOri.stdout === rAble.stdout;
    return {
      matched: ok,
      oriParsed,
      ableParsed,
      detail: ok
        ? `stdout matched (${JSON.stringify(rAble.stdout)})`
        : `stdout mismatch: ori=${JSON.stringify(rOri.stdout)} proc=${JSON.stringify(rProc.stdout)} able=${JSON.stringify(rAble.stdout)}`,
    };
  }

  if (oriCode === undefined) {
    const [rProc, rAble] = await Promise.all([
      runBunScript(buildProbeHarness(procCode, probes)),
      runBunScript(buildProbeHarness(ableCode, probes)),
    ]);
    if (!rProc.ok || !rAble.ok) {
      return {
        matched: false,
        oriParsed,
        ableParsed,
        detail: `probe execution failed (proc=${rProc.ok}:${rProc.err}, able=${rAble.ok}:${rAble.err})`,
      };
    }
    if (rProc.stdout !== rAble.stdout) {
      return {
        matched: false,
        oriParsed,
        ableParsed,
        detail: `probe mismatch: proc=${rProc.stdout} able=${rAble.stdout}`,
      };
    }
    const expErr = checkProbeExpectations(rAble.stdout, probes);
    return {
      matched: expErr === null,
      oriParsed,
      ableParsed,
      detail: expErr ?? "all probes matched (proc==able)",
    };
  }

  const [rOri, rProc, rAble] = await Promise.all([
    runBunScript(buildProbeHarness(oriCode, probes)),
    runBunScript(buildProbeHarness(procCode, probes)),
    runBunScript(buildProbeHarness(ableCode, probes)),
  ]);
  if (!rOri.ok || !rProc.ok || !rAble.ok) {
    return {
      matched: false,
      oriParsed,
      ableParsed,
      detail: `probe execution failed (ori=${rOri.ok}:${rOri.err}, proc=${rProc.ok}:${rProc.err}, able=${rAble.ok}:${rAble.err})`,
    };
  }
  const ok = rOri.stdout === rProc.stdout && rOri.stdout === rAble.stdout;
  return {
    matched: ok,
    oriParsed,
    ableParsed,
    detail: ok
      ? "all probes matched"
      : `probe mismatch: ori=${rOri.stdout} proc=${rProc.stdout} able=${rAble.stdout}`,
  };
}
