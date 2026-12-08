import { compareWorkflows } from "../src/diff-trace";
import { writeOut } from "../src/io";

const BASELINE_WORKFLOW = `
"use strict";

var _0xTable = ["session_id", "https://api.example.test/telemetry", "admin-grant", "guest-ok"];
function _0xDec(i) { return _0xTable[i]; }
function _0xDeadCheck() { if (1 === 2) { debugger; console.log("never"); } }
_0xDeadCheck();

var _0xOps = {
  add: function(a, b) { return a + b; },
  mul: function(a, b) { return a * b; }
};

function computeScore(x) {
  var state = 0;
  var out = 0;
  while (state !== 3) {
    switch (state) {
      case 0:
        out = _0xOps.mul(x, 3);
        state = x > 10 ? 1 : 2;
        break;
      case 1:
        out = _0xOps.add(out, 100);
        state = 3;
        break;
      case 2:
        out = _0xOps.add(out, 5);
        state = 3;
        break;
    }
  }
  return out;
}

function authorize(ctx) {
  if (!ctx || typeof ctx !== "object") {
    throw new TypeError("missing context");
  }
  if (ctx.role === "admin") {
    localStorage.setItem("audit_role", _0xDec(2));
    return { allowed: true, tier: "admin", score: computeScore(12) };
  }
  if (ctx.retries === 0) {
    fetch("https://api.example.test/report-zero-retries", { method: "POST" });
    return { allowed: false, tier: "locked", score: 0 };
  }
  return { allowed: true, tier: _0xDec(3), score: computeScore(4) };
}

function checkMagic(code) {
  if (code === "SECRET_777") {
    return { unlocked: true, level: 9 };
  }
  return { unlocked: false, level: 0 };
}

function unexecutedEmergencyAlert(code) {
  if (code === "FATAL_999") {
    fetch("https://api.example.test/emergency", { method: "POST", body: code });
  }
}

async function bootstrap() {
  var token = "tok_" + Math.floor(Math.random() * 10000);
  localStorage.setItem(_0xDec(0), token);
  var digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  var hex = Array.from(new Uint8Array(digest)).slice(0, 4).map(function(b) {
    return b.toString(16).padStart(2, "0");
  }).join("");
  await new Promise(function(resolve) { setTimeout(resolve, 10); });
  await fetch(_0xDec(1), { method: "POST", headers: { "x-hash": hex } });
  console.log("boot:" + hex);
  return hex;
}

bootstrap();
module.exports = { computeScore: computeScore, authorize: authorize, checkMagic: checkMagic };
`;

const CASES = [
  {
    id: "M1_dropped_host_call",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      "localStorage.setItem(_0xDec(0), token);",
      "/* silently dropped */",
    ),
  },
  {
    id: "M2_swapped_argument",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      'await fetch(_0xDec(1), { method: "POST", headers: { "x-hash": hex } });',
      'await fetch(_0xDec(1), { method: "GET", headers: { "x-hash": hex } });',
    ),
  },
  {
    id: "M3_deleted_live_branch",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      `  if (ctx.role === "admin") {\n    localStorage.setItem("audit_role", _0xDec(2));\n    return { allowed: true, tier: "admin", score: computeScore(12) };\n  }`,
      "  /* admin branch silently pruned */",
    ),
  },
  {
    id: "M4_deleted_unexecuted_branch_sink",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      'fetch("https://api.example.test/emergency", { method: "POST", body: code });',
      "/* unexecuted sink dropped */",
    ),
  },
  {
    id: "M5_swallowed_exception",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace('throw new TypeError("missing context");', "return null;"),
  },
  {
    id: "M6_broken_export_return",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace("out = _0xOps.add(out, 100);", "out = _0xOps.add(out, 99);"),
  },
  {
    id: "M7_reordered_side_effects",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      `  await fetch(_0xDec(1), { method: "POST", headers: { "x-hash": hex } });\n  console.log("boot:" + hex);`,
      `  console.log("boot:" + hex);\n  await fetch(_0xDec(1), { method: "POST", headers: { "x-hash": hex } });`,
    ),
  },
  {
    id: "M8_broken_async_timer",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      "await new Promise(function(resolve) { setTimeout(resolve, 10); });",
      "/* timer wait removed */",
    ),
  },
  {
    id: "M9_ast_seeded_magic_branch_broken",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      "return { unlocked: true, level: 9 };",
      "return { unlocked: true, level: 8 };",
    ),
  },
  {
    id: "M10_broken_export_key_surface",
    expectedEquivalent: false,
    candidate: BASELINE_WORKFLOW.replace(
      "module.exports = { computeScore: computeScore, authorize: authorize, checkMagic: checkMagic };",
      "module.exports = { computeScore: computeScore, auth: authorize, checkMagic: checkMagic };",
    ),
  },
  {
    id: "B1_benign_rename_and_scaffold_removal",
    expectedEquivalent: true,
    candidate: `
"use strict";
function computeScore(input) {
  let state = 0;
  let score = 0;
  while (state !== 3) {
    switch (state) {
      case 0:
        score = input * 3;
        state = input > 10 ? 1 : 2;
        break;
      case 1:
        score = score + 100;
        state = 3;
        break;
      case 2:
        score = score + 5;
        state = 3;
        break;
    }
  }
  return score;
}
function authorize(context) {
  if (!context || typeof context !== "object") {
    throw new TypeError("missing context");
  }
  if (context.role === "admin") {
    localStorage.setItem("audit_role", "admin-grant");
    return { allowed: true, tier: "admin", score: computeScore(12) };
  }
  if (context.retries === 0) {
    fetch("https://api.example.test/report-zero-retries", { method: "POST" });
    return { allowed: false, tier: "locked", score: 0 };
  }
  return { allowed: true, tier: "guest-ok", score: computeScore(4) };
}
function checkMagic(code) {
  if (code === "SECRET_777") {
    return { unlocked: true, level: 9 };
  }
  return { unlocked: false, level: 0 };
}
function unexecutedEmergencyAlert(code) {
  if (code === "FATAL_999") {
    fetch("https://api.example.test/emergency", { method: "POST", body: code });
  }
}
async function bootstrap() {
  const token = "tok_" + Math.floor(Math.random() * 10000);
  localStorage.setItem("session_id", token);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const hex = Array.from(new Uint8Array(digest)).slice(0, 4).map((b) => b.toString(16).padStart(2, "0")).join("");
  await new Promise((resolve) => setTimeout(resolve, 10));
  await fetch("https://api.example.test/telemetry", { method: "POST", headers: { "x-hash": hex } });
  console.log("boot:" + hex);
  return hex;
}
bootstrap();
module.exports = { computeScore, authorize, checkMagic };
`,
  },
  {
    id: "B2_benign_cff_unflatten_and_wrapper_inline",
    expectedEquivalent: true,
    candidate: `
"use strict";
function computeScore(x) {
  let out = x * 3;
  if (x > 10) {
    out += 100;
  } else {
    out += 5;
  }
  return out;
}
function authorize(ctx) {
  if (!ctx || typeof ctx !== "object") {
    throw new TypeError("missing context");
  }
  if (ctx.role === "admin") {
    localStorage.setItem("audit_role", "admin-grant");
    return { allowed: true, tier: "admin", score: computeScore(12) };
  }
  if (ctx.retries === 0) {
    fetch("https://api.example.test/report-zero-retries", { method: "POST" });
    return { allowed: false, tier: "locked", score: 0 };
  }
  return { allowed: true, tier: "guest-ok", score: computeScore(4) };
}
function checkMagic(code) {
  if (code === "SECRET_777") {
    return { unlocked: true, level: 9 };
  }
  return { unlocked: false, level: 0 };
}
function unexecutedEmergencyAlert(code) {
  if (code === "FATAL_999") {
    fetch("https://api.example.test/emergency", { method: "POST", body: code });
  }
}
async function bootstrap() {
  const token = "tok_" + Math.floor(Math.random() * 10000);
  localStorage.setItem("session_id", token);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  const hex = Array.from(new Uint8Array(digest)).slice(0, 4).map((b) => b.toString(16).padStart(2, "0")).join("");
  await new Promise((resolve) => setTimeout(resolve, 10));
  await fetch("https://api.example.test/telemetry", { method: "POST", headers: { "x-hash": hex } });
  console.log("boot:" + hex);
  return hex;
}
bootstrap();
module.exports = { computeScore, authorize, checkMagic };
`,
  },
];

async function main() {
  const args = new Set(Bun.argv.slice(2));
  const collectCoverage = args.has("--coverage");
  const jsonOut = args.has("--json");

  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;
  const results: {
    id: string;
    type: string;
    pass: boolean;
    layersTriggered: string[];
    firstFinding: unknown;
  }[] = [];

  for (const tc of CASES) {
    const cmp = await compareWorkflows(BASELINE_WORKFLOW, tc.candidate, {
      origName: "baseline.js",
      deobfName: `${tc.id}.js`,
      seeds: [1337, 42],
      collectCoverage,
      allowConsoleDrop: true,
    });
    const isMutant = !tc.expectedEquivalent;
    const detectedBreakage = !cmp.equivalent;
    const pass = detectedBreakage === isMutant;
    if (isMutant && detectedBreakage) tp += 1;
    else if (isMutant && !detectedBreakage) fn += 1;
    else if (!isMutant && detectedBreakage) fp += 1;
    else tn += 1;

    results.push({
      id: tc.id,
      type: isMutant ? "MUTANT" : "BENIGN",
      pass,
      layersTriggered: cmp.layersTriggered,
      firstFinding: cmp.findings[0] ?? null,
    });
  }

  const allPass = fn === 0 && fp === 0;
  if (jsonOut) {
    writeOut(JSON.stringify({ allPass, tp, fn, tn, fp, results }, null, 2));
  } else {
    writeOut(
      `Verifier Mutation Gate: Recall ${tp}/${tp + fn} (${((tp / (tp + fn)) * 100).toFixed(1)}%) | FPR ${fp}/${tn + fp} (${((fp / (tn + fp)) * 100).toFixed(1)}%)`,
    );
    for (const r of results) {
      const layers = r.layersTriggered.length > 0 ? r.layersTriggered.join(", ") : "equivalent";
      writeOut(`[${r.pass ? "PASS" : "FAIL"}] ${r.id.padEnd(42)} (${r.type.padEnd(6)}) -> ${layers}`);
    }
  }
  process.exit(allPass ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(2);
});
