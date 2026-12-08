import fs from "node:fs";
import { writeOut } from "./io";
import path from "node:path";
import { resolveAnalyzerPath, runDeobfuscate, runSignal } from "./analyzer";
import { compareWorkflows } from "./diff-trace";
import { estimateComplexity, hashDirRecursive, runExecOracle, sha256Text } from "./metrics";
import { type BenchCase, type BenchResult, type ExecMode, goalBudgetMs } from "./schema";

interface CliOpts {
  analyzer?: string;
  filter: string;
  category: string;
  suite: string;
  kind: "" | "synthetic" | "wild";
  concurrency: number;
  workflowVerify: boolean;
  listOnly: boolean;
  jsonOut: boolean;
}

function parseCli(argv: string[]): CliOpts {
  const opts: CliOpts = {
    filter: "",
    category: "",
    suite: "",
    kind: "",
    concurrency: 2,
    workflowVerify: false,
    listOnly: false,
    jsonOut: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--list") opts.listOnly = true;
    else if (a === "--json") opts.jsonOut = true;
    else if (a === "--workflow-verify") opts.workflowVerify = true;
    else if (a === "--analyzer") opts.analyzer = argv[++i];
    else if (a.startsWith("--analyzer=")) opts.analyzer = a.slice(11);
    else if (a === "--filter") opts.filter = argv[++i] ?? "";
    else if (a.startsWith("--filter=")) opts.filter = a.slice(9);
    else if (a === "--category") opts.category = argv[++i] ?? "";
    else if (a.startsWith("--category=")) opts.category = a.slice(11);
    else if (a === "--suite") opts.suite = argv[++i] ?? "";
    else if (a.startsWith("--suite=")) opts.suite = a.slice(8);
    else if (a === "--kind") opts.kind = (argv[++i] ?? "") as CliOpts["kind"];
    else if (a.startsWith("--kind=")) opts.kind = a.slice(7) as CliOpts["kind"];
    else if (a === "--concurrency") opts.concurrency = Math.max(1, Math.min(4, Number(argv[++i]) || 2));
    else if (a.startsWith("--concurrency=")) opts.concurrency = Math.max(1, Math.min(4, Number(a.slice(14)) || 2));
  }
  return opts;
}

function resolveInputRel(spec: BenchCase): string {
  const rel = spec.files.wild ?? spec.files.proc;
  if (!rel) {
    throw new Error(`benchmark case ${spec.id} must specify files.proc or files.wild`);
  }
  return rel;
}

function resolveCaseKind(spec: BenchCase): "synthetic" | "wild" {
  if (spec.provenance?.kind) return spec.provenance.kind;
  const inputRel = resolveInputRel(spec);
  if (spec.files.wild || /\.(wild)\.[^.]+$/.test(inputRel) || !spec.files.ori) {
    return "wild";
  }
  return "synthetic";
}

async function discoverCases(benchRoot: string): Promise<{ path: string; spec: BenchCase }[]> {
  const glob = new Bun.Glob("cases/**/*.bench.ts");
  const files: string[] = [];
  for await (const rel of glob.scan({ cwd: benchRoot })) {
    files.push(path.join(benchRoot, rel));
  }
  files.sort();
  const loaded: { path: string; spec: BenchCase }[] = [];
  for (const absPath of files) {
    const mod = (await import(absPath)) as { default: BenchCase };
    loaded.push({ path: absPath, spec: mod.default });
  }
  return loaded;
}

function matchesPattern(haystack: string, pattern: string | RegExp): boolean {
  return typeof pattern === "string" ? haystack.includes(pattern) : pattern.test(haystack);
}

function computeScore(
  parsedOk: boolean,
  execMatch: boolean,
  deterministic: boolean,
  withinBudget: boolean,
  failures: string[],
  obfSignalsBefore: number,
  obfSignalsAfter: number,
): number {
  if (!parsedOk) return 0;
  let score = 100;
  if (!execMatch) score -= 45;
  if (!deterministic) score -= 20;
  if (!withinBudget) score -= 15;
  if (obfSignalsAfter > 0 && obfSignalsAfter >= obfSignalsBefore && obfSignalsBefore > 0) {
    score -= 10;
  }
  const otherFailures = failures.filter(
    (f) => !f.startsWith("exec:") && !f.includes("determinism") && !f.includes("budget"),
  );
  score -= otherFailures.length * 10;
  return Math.max(0, score);
}

async function main(): Promise<void> {
  const benchRoot = path.resolve(import.meta.dir, "..");
  const opts = parseCli(Bun.argv.slice(2));
  const analyzerBin = resolveAnalyzerPath(opts.analyzer, benchRoot);

  const allCases = await discoverCases(benchRoot);
  const selected = allCases.filter(({ spec }) => {
    const kind = resolveCaseKind(spec);
    const suite = spec.suite ?? "curated";
    if (opts.suite && suite !== opts.suite) return false;
    if (opts.kind && kind !== opts.kind) return false;
    if (opts.category && spec.category !== opts.category) return false;
    if (opts.filter && !spec.id.includes(opts.filter) && !spec.tags.some((t) => t.includes(opts.filter))) {
      return false;
    }
    return true;
  });

  if (opts.listOnly) {
    for (const { spec } of selected) {
      const provenanceKind = resolveCaseKind(spec);
      const suite = spec.suite ?? "curated";
      const isWild = provenanceKind === "wild" || !spec.files.ori;
      const execMode: ExecMode = spec.execMode ?? (isWild ? "static-only" : "stdout");
      writeOut(
        `${spec.id} [${suite} / ${spec.category} / ${provenanceKind} / ${spec.difficulty} / tier=${spec.tier ?? "static"} / exec=${execMode}]`,
      );
    }
    return;
  }

  if (!fs.existsSync(analyzerBin)) {
    console.error(`analyzer binary not found at ${analyzerBin} (build with \`cargo build -p cli\`)`);
    process.exit(2);
  }

  const outRoot = path.join(benchRoot, "out");
  fs.mkdirSync(outRoot, { recursive: true });
  fs.writeFileSync(path.join(outRoot, "package.json"), '{"type":"commonjs"}\n', "utf8");

  async function evaluateOne(casePath: string, spec: BenchCase): Promise<BenchResult> {
    const caseDir = path.dirname(casePath);
    const suite = spec.suite ?? "curated";
    const provenanceKind = resolveCaseKind(spec);
    const isWild = provenanceKind === "wild" || !spec.files.ori;
    const execMode: ExecMode = spec.execMode ?? (isWild ? "static-only" : "stdout");
    const unsafeToExecute = spec.provenance?.unsafeToExecute ?? (isWild && spec.execMode === undefined);

    const inputRel = resolveInputRel(spec);
    const oriPath = spec.files.ori ? path.resolve(caseDir, spec.files.ori) : undefined;
    const refPath = spec.files.ref ? path.resolve(caseDir, spec.files.ref) : undefined;
    const procPath = path.resolve(caseDir, inputRel);
    const oriCode = oriPath ? fs.readFileSync(oriPath, "utf8") : undefined;
    const refCode = refPath ? fs.readFileSync(refPath, "utf8") : undefined;
    const procCode = fs.readFileSync(procPath, "utf8");

    const caseOutDir = path.join(outRoot, spec.id);
    fs.mkdirSync(caseOutDir, { recursive: true });
    const ableFileName =
      spec.files.able ?? `${path.basename(inputRel).replace(/\.(proc|wild)\.[^.]+$/, "").replace(/\.[^.]+$/, "")}.able.js`;
    const ablePath = path.join(caseOutDir, ableFileName);

    const extraArgs = [...(spec.analyzerArgs ?? [])];
    if (spec.tier === "wasm-eval" && !extraArgs.includes("--wasm-eval")) extraArgs.push("--wasm-eval");
    if (spec.tier === "sandbox-boa" && !extraArgs.includes("--allow-sandbox")) extraArgs.push("--allow-sandbox");

    const budgetMs = spec.timeoutMs ?? goalBudgetMs(Buffer.byteLength(procCode, "utf8"));
    const run1Dir = path.join(caseOutDir, "run1");
    const run1 = await runDeobfuscate(analyzerBin, procPath, run1Dir, extraArgs, budgetMs);
    fs.writeFileSync(ablePath, run1.flatCode, "utf8");

    let deterministic = true;
    const detRuns = spec.determinismRuns ?? 2;
    if (detRuns >= 2) {
      const hash1 = hashDirRecursive(run1Dir);
      const run2Dir = path.join(caseOutDir, "run2");
      await runDeobfuscate(analyzerBin, procPath, run2Dir, extraArgs, budgetMs);
      const hash2 = hashDirRecursive(run2Dir);
      deterministic = hash1 === hash2;
      fs.rmSync(run2Dir, { recursive: true, force: true });
    }

    const [sigOri, sigProc, sigAble] = await Promise.all([
      oriPath ? runSignal(analyzerBin, oriPath) : Promise.resolve(undefined),
      runSignal(analyzerBin, procPath),
      runSignal(analyzerBin, ablePath),
    ]);

    const bundleEntry = path.join(run1Dir, "index.js");
    const ableEntryFile =
      run1.manifest?.format === "bundle" && fs.existsSync(bundleEntry) ? bundleEntry : undefined;
    let ableModuleFiles: string[] | undefined;
    if (ableEntryFile) {
      const modsDir = path.join(run1Dir, "modules");
      const extraMods = fs.existsSync(modsDir)
        ? fs
            .readdirSync(modsDir)
            .filter((name) => name.endsWith(".js") || name.endsWith(".mjs") || name.endsWith(".cjs"))
            .sort()
            .map((name) => path.join(modsDir, name))
        : [];
      ableModuleFiles = [ableEntryFile, ...extraMods];
    }

    // Stage CJS copies inside caseOutDir (under out/package.json type=commonjs) for file execution.
    let oriExecPath: string | undefined;
    if (oriCode !== undefined && execMode === "stdout") {
      oriExecPath = path.join(caseOutDir, "_ori.exec.js");
      fs.writeFileSync(oriExecPath, oriCode, "utf8");
    }
    let procExecPath: string | undefined;
    if (execMode === "stdout" && !unsafeToExecute) {
      procExecPath = path.join(caseOutDir, "_proc.exec.js");
      fs.writeFileSync(procExecPath, procCode, "utf8");
    }

    const execRes = await runExecOracle(
      oriCode,
      procCode,
      run1.flatCode,
      execMode,
      spec.probes,
      {
        oriFilePath: oriExecPath,
        procFilePath: procExecPath,
        ableEntryFile,
        ableFilePath: ablePath,
        ableModuleFiles,
      },
      unsafeToExecute,
      spec.jsxSyntax ?? false,
    );

    const issuesCount = run1.manifest?.totals.issues ?? 0;
    const failures: string[] = [];
    if (spec.provenance?.sha256) {
      const actualSha = sha256Text(procCode);
      if (actualSha !== spec.provenance.sha256.toLowerCase()) {
        failures.push(`sha256 mismatch: expected ${spec.provenance.sha256}, got ${actualSha}`);
      }
    }
    if (run1.timedOut) failures.push(`timed out after ${budgetMs}ms`);
    if (run1.exitCode !== 0) failures.push(`analyzer exited ${run1.exitCode}: ${run1.stderr.trim()}`);
    if (!execRes.ableParsed) failures.push("recovered .able.js failed syntax check");
    if (!execRes.matched) failures.push(`exec: ${execRes.detail}`);
    if (!deterministic) failures.push("determinism: run1 != run2");
    if (run1.elapsedMs > budgetMs) failures.push(`budget exceeded: ${run1.elapsedMs}ms > ${budgetMs}ms`);
    if (spec.maxIssues !== undefined && issuesCount > spec.maxIssues) {
      failures.push(`manifest issues ${issuesCount} > max ${spec.maxIssues}`);
    }

    let workflowMatch: boolean | undefined;
    if (opts.workflowVerify && execRes.ableParsed && !unsafeToExecute && execMode !== "static-only") {
      const wf = await compareWorkflows(procCode, run1.flatCode, {
        origName: path.basename(procPath),
        deobfName: ableFileName,
        seed: 1337,
        staticFootprint: false,
      });
      workflowMatch = wf.equivalent;
      if (!wf.equivalent) {
        const first = wf.findings[0];
        failures.push(`workflow: ${first?.layer}:${first?.field}`);
      }
    }

    for (const pat of spec.mustContain ?? []) {
      if (!matchesPattern(run1.flatCode, pat)) {
        failures.push(`mustContain missing: ${String(pat)}`);
      }
    }
    for (const pat of spec.mustNotContain ?? []) {
      if (matchesPattern(run1.flatCode, pat)) {
        failures.push(`mustNotContain present: ${String(pat)}`);
      }
    }
    for (const exp of spec.expectedOutputFiles ?? []) {
      const target = path.join(run1Dir, exp.path);
      if (!fs.existsSync(target)) {
        failures.push(`missing expected output path: ${exp.path}`);
      } else if (exp.mustContain !== undefined) {
        const content = fs.readFileSync(target, "utf8");
        if (!matchesPattern(content, exp.mustContain)) {
          failures.push(`output ${exp.path} missing: ${String(exp.mustContain)}`);
        }
      }
    }

    let bundlerInfo: BenchResult["bundler"];
    if (spec.bundler && run1.manifest && run1.graph) {
      const mods = run1.manifest.totals.modules;
      const internalEdges = run1.graph.edges.filter((e) => !e.external);
      const resolvedEdges = internalEdges.filter((e) => e.resolved).length;
      bundlerInfo = { modules: mods, resolvedEdges, totalInternalEdges: internalEdges.length };
      if (spec.bundler.minModules !== undefined && mods < spec.bundler.minModules) {
        failures.push(`bundler modules ${mods} < min ${spec.bundler.minModules}`);
      }
      if (spec.bundler.exactModules !== undefined && mods !== spec.bundler.exactModules) {
        failures.push(`bundler modules ${mods} != exact ${spec.bundler.exactModules}`);
      }
      if (spec.bundler.minResolvedEdgeRatio !== undefined && internalEdges.length > 0) {
        const ratio = resolvedEdges / internalEdges.length;
        if (ratio < spec.bundler.minResolvedEdgeRatio) {
          failures.push(`bundler resolved edge ratio ${ratio.toFixed(2)} < ${spec.bundler.minResolvedEdgeRatio}`);
        }
      }
    }

    const cOri = oriCode !== undefined ? estimateComplexity(oriCode) : undefined;
    const cRef = refCode !== undefined ? estimateComplexity(refCode) : undefined;
    const cProc = estimateComplexity(procCode);
    const cAble = estimateComplexity(run1.flatCode);

    if (spec.size?.expectSmallerThanProc && cAble.bytes >= cProc.bytes) {
      failures.push(`size ${cAble.bytes}B >= proc ${cProc.bytes}B`);
    }
    if (spec.size?.maxRatioVsProc !== undefined && cProc.bytes > 0) {
      const ratio = cAble.bytes / cProc.bytes;
      if (ratio > spec.size.maxRatioVsProc) {
        failures.push(`size ratio ${ratio.toFixed(2)} > max ${spec.size.maxRatioVsProc}`);
      }
    }
    if (spec.complexity?.maxObfuscatedIdsOut !== undefined && cAble.obfuscatedIdCount > spec.complexity.maxObfuscatedIdsOut) {
      failures.push(`obfuscated IDs ${cAble.obfuscatedIdCount} > max ${spec.complexity.maxObfuscatedIdsOut}`);
    }
    if (spec.complexity?.expectObfuscatedIdDrop && cProc.obfuscatedIdCount > 0 && cAble.obfuscatedIdCount >= cProc.obfuscatedIdCount) {
      failures.push(`obfuscated IDs did not drop (${cProc.obfuscatedIdCount} -> ${cAble.obfuscatedIdCount})`);
    }
    if (spec.signals?.maxObfuscationSignalsOut !== undefined) {
      if (sigAble.highYieldObfuscation.length > spec.signals.maxObfuscationSignalsOut) {
        failures.push(
          `high-yield obfuscation signals ${sigAble.highYieldObfuscation.length} > max ${spec.signals.maxObfuscationSignalsOut} (${sigAble.highYieldObfuscation.join(", ")})`,
        );
      }
    }
    if (
      spec.signals?.requireObfuscationDrop &&
      sigProc.highYieldObfuscation.length > 0 &&
      sigAble.highYieldObfuscation.length >= sigProc.highYieldObfuscation.length
    ) {
      failures.push(
        `high-yield obfuscation signals did not drop (${sigProc.highYieldObfuscation.length} -> ${sigAble.highYieldObfuscation.length})`,
      );
    }
    const allProcSig = new Set([...sigProc.obfuscation, ...sigProc.antiAnalysis, ...sigProc.tech]);
    for (const procId of spec.signals?.expectedProcSignals ?? []) {
      if (!allProcSig.has(procId)) {
        failures.push(`missing expected proc signal ${procId}`);
      }
    }
    const preserveSecurity = spec.signals?.preserveProcSecuritySignals ?? isWild;
    if (preserveSecurity) {
      for (const procSecId of sigProc.security) {
        if (!sigAble.security.includes(procSecId)) {
          failures.push(`dropped proc security signal ${procSecId}`);
        }
      }
    }
    for (const secId of spec.signals?.expectedSecurityIds ?? []) {
      if (!sigAble.security.includes(secId)) {
        failures.push(`missing security signal ${secId}`);
      }
    }

    const score = computeScore(
      execRes.ableParsed,
      execRes.matched,
      deterministic,
      run1.elapsedMs <= budgetMs,
      failures,
      sigProc.highYieldObfuscation.length,
      sigAble.highYieldObfuscation.length,
    );

    return {
      id: spec.id,
      suite,
      category: spec.category,
      provenanceKind,
      execMode,
      difficulty: spec.difficulty,
      tier: spec.tier ?? "static",
      passed: failures.length === 0,
      score,
      elapsedMs: run1.elapsedMs,
      budgetMs,
      deterministic,
      parsedOk: execRes.ableParsed,
      execMatch: execRes.matched,
      workflowMatch,
      issuesCount,
      ablePath: path.relative(benchRoot, ablePath),
      complexity: { ori: cOri, proc: cProc, able: cAble, ref: cRef },
      signals: { ori: sigOri, proc: sigProc, able: sigAble },
      bundler: bundlerInfo,
      failures,
    };
  }

  const results: BenchResult[] = new Array(selected.length);
  let cursor = 0;
  async function worker(): Promise<void> {
    while (cursor < selected.length) {
      const idx = cursor++;
      const item = selected[idx];
      results[idx] = await evaluateOne(item.path, item.spec);
    }
  }
  await Promise.all(Array.from({ length: opts.concurrency }, () => worker()));

  const reportPath = path.join(outRoot, "report.json");
  const passedCount = results.filter((r) => r.passed).length;
  const avgScore = results.length === 0 ? 0 : Math.round(results.reduce((a, r) => a + r.score, 0) / results.length);
  const totalProcBytes = results.reduce((a, r) => a + r.complexity.proc.bytes, 0);
  const totalAbleBytes = results.reduce((a, r) => a + r.complexity.able.bytes, 0);
  const report = {
    schema: 1,
    analyzer: path.relative(benchRoot, analyzerBin),
    total: results.length,
    passed: passedCount,
    avgScore,
    totalProcBytes,
    totalAbleBytes,
    results,
  };
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");

  if (opts.jsonOut) {
    writeOut(JSON.stringify(report, null, 2));
  } else {
    const idWidth = Math.max(34, ...results.map((r) => r.id.length + 1));
    writeOut(
      `${"case".padEnd(idWidth)} ${"cat".padEnd(11)} ${"status".padEnd(6)} ${"exec".padEnd(5)} ${"det".padEnd(4)} ${"bytes(ori/proc/able)".padEnd(22)} ${"ms".padEnd(6)} score`,
    );
    for (const r of results) {
      const bytesCol = `${r.complexity.ori ? r.complexity.ori.bytes : "-"}/${r.complexity.proc.bytes}/${r.complexity.able.bytes}`;
      const execCol = r.execMode === "static-only" ? (r.parsedOk ? "stat" : "FAIL") : (r.execMatch ? "ok" : "FAIL");
      writeOut(
        `${r.id.padEnd(idWidth)} ${r.category.padEnd(11)} ${(r.passed ? "PASS" : "FAIL").padEnd(6)} ${execCol.padEnd(5)} ${(r.deterministic ? "ok" : "FAIL").padEnd(4)} ${bytesCol.padEnd(22)} ${`${r.elapsedMs}ms`.padEnd(6)} ${r.score}`,
      );
      for (const f of r.failures) {
        writeOut(`  -> ${f}`);
      }
    }
    writeOut(
      `\nSummary: ${passedCount}/${results.length} passed, avg score ${avgScore}/100, bytes ${totalProcBytes} -> ${totalAbleBytes} -> ${path.relative(benchRoot, reportPath)}`,
    );
  }

  if (passedCount !== results.length) {
    process.exit(1);
  }
}

await main();
