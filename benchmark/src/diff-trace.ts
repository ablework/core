// @ts-nocheck
/**
 * Neon Differential Workflow & Host-Interaction Verifier (v2).
 *
 * Combines four verification layers with zero external npm dependencies:
 *   L1. Static Host-Effect Footprint Diff (SHEFD) — catches dropped host-API
 *       sinks even inside unexecuted branches.
 *   L2. Deterministic Async-Aware `node:vm` Workflow Tracing — Proxy/shim
 *       recording of DOM, Canvas, Fetch, XHR, WebSocket, Crypto, Storage,
 *       Console, and Timers with a virtual timer queue + microtask drain.
 *   L3. AST-Seeded Multi-Input Exported-Function Probing — extracts literal
 *       comparison constants (`===`, `!==`, `case`, `<`, `>`) from source to
 *       seed probe inputs automatically and compares returns, exceptions, and
 *       per-call host-effect traces.
 *   L4. Optional V8 `node:inspector` Precise Coverage (`--coverage`).
 *
 * Usage:
 *   node tools/diff-trace.mjs <original.js> <deobfuscated.js> [options]
 *
 * Options:
 *   --seed <n>            Single PRNG seed (default: 1337)
 *   --seeds <a,b,c>       Comma-separated PRNG seeds (e.g. 1337,42,9999)
 *   --timeout <ms>        VM execution timeout per run (default: 5000)
 *   --no-static-footprint Disable L1 static host-effect footprint pre-check
 *   --allow-console-drop  Allow console.* static count drops (dead-code/self-defending)
 *   --no-probe            Disable L3 exported-function differential probing
 *   --coverage            Collect V8 inspector precise coverage delta
 *   --json                Emit structured JSON report
 */

import crypto from "node:crypto";
import { writeOut } from "./io";
import fs from "node:fs";
import inspector from "node:inspector";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

// =============================================================================
// Deterministic PRNG & Canonical Value Summarizer
// =============================================================================

function mulberry32(initialSeed) {
  let state = initialSeed >>> 0;
  return function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function summarizeValue(val, depth = 0, seen = new WeakSet()) {
  if (depth > 4) return "[Depth]";
  if (val === null) return "null";
  if (val === undefined) return "undefined";
  const t = typeof val;
  if (t === "string") {
    return JSON.stringify(val.length > 240 ? `${val.slice(0, 240)}...` : val);
  }
  if (t === "number") {
    if (Object.is(val, -0)) return "-0";
    return String(val);
  }
  if (t === "boolean" || t === "bigint") return String(val);
  if (t === "symbol") return val.toString();
  if (t === "function") return `[Function:${val.name || "anon"}]`;
  if (val instanceof Error) return `[Error:${val.name}:${val.message}]`;
  if (val instanceof RegExp) return val.toString();
  if (val instanceof Date) return `Date(${val.toISOString()})`;
  if (val instanceof Uint8Array) {
    return `Uint8Array(${val.length})[${Array.from(val.slice(0, 24)).join(",")}]`;
  }
  if (val instanceof ArrayBuffer) {
    return summarizeValue(new Uint8Array(val), depth + 1, seen);
  }
  if (typeof val === "object") {
    if (seen.has(val)) return "[Circular]";
    seen.add(val);
    if (Array.isArray(val)) {
      return `[${val
        .slice(0, 48)
        .map((v) => summarizeValue(v, depth + 1, seen))
        .join(",")}]`;
    }
    try {
      const keys = Object.keys(val).sort().slice(0, 32);
      return `{${keys
        .map((k) => `${k}:${summarizeValue(val[k], depth + 1, seen)}`)
        .join(",")}}`;
    } catch {
      return "[Object]";
    }
  }
  return String(val);
}

// =============================================================================
// Layer 1: Static Host-Effect Footprint Extractor & Diff (SHEFD)
// =============================================================================

const HOST_GLOBAL_CALLS = new Set([
  "fetch",
  "setTimeout",
  "setInterval",
  "clearTimeout",
  "clearInterval",
  "queueMicrotask",
  "XMLHttpRequest",
  "WebSocket",
  "RTCPeerConnection",
  "EventSource",
  "Worker",
  "importScripts",
]);

const HOST_MEMBER_ROOTS = new Set([
  "console",
  "document",
  "localStorage",
  "sessionStorage",
  "crypto",
  "navigator",
  "location",
  "performance",
  "history",
  "indexedDB",
  "caches",
  "chrome",
  "browser",
]);

const SCAFFOLD_CONSOLE_METHODS = new Set([
  "log",
  "warn",
  "info",
  "error",
  "exception",
  "table",
  "trace",
]);

export function tokenizeJs(source) {
  const tokens = [];
  const n = source.length;
  let i = 0;
  const templateBraceStack = [];

  const scanTemplateChunk = () => {
    let val = "";
    while (i < n) {
      if (source[i] === "\\" && i + 1 < n) {
        val += source[i] + source[i + 1];
        i += 2;
      } else if (source[i] === "`") {
        i += 1;
        tokens.push({ type: "string", value: val });
        return;
      } else if (source[i] === "$" && source[i + 1] === "{") {
        i += 2;
        tokens.push({ type: "string", value: val });
        templateBraceStack.push(0);
        return;
      } else {
        val += source[i];
        i += 1;
      }
    }
    tokens.push({ type: "string", value: val });
  };

  while (i < n) {
    const ch = source[i];
    if (ch <= " ") {
      i += 1;
      continue;
    }
    if (ch === "/" && source[i + 1] === "/") {
      i += 2;
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && source[i + 1] === "*") {
      i += 2;
      while (i < n && !(source[i] === "*" && source[i + 1] === "/")) i += 1;
      i += 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      const quote = ch;
      let val = "";
      i += 1;
      while (i < n && source[i] !== quote) {
        if (source[i] === "\\" && i + 1 < n) {
          val += source[i] + source[i + 1];
          i += 2;
        } else {
          val += source[i];
          i += 1;
        }
      }
      i += 1;
      tokens.push({ type: "string", value: val });
      continue;
    }
    if (ch === "`") {
      i += 1;
      scanTemplateChunk();
      continue;
    }
    if (templateBraceStack.length > 0) {
      if (ch === "{") {
        templateBraceStack[templateBraceStack.length - 1] += 1;
        tokens.push({ type: "punct", value: ch });
        i += 1;
        continue;
      }
      if (ch === "}") {
        const depth = templateBraceStack[templateBraceStack.length - 1];
        if (depth === 0) {
          templateBraceStack.pop();
          i += 1;
          scanTemplateChunk();
          continue;
        }
        templateBraceStack[templateBraceStack.length - 1] = depth - 1;
        tokens.push({ type: "punct", value: ch });
        i += 1;
        continue;
      }
    }
    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < n && /[A-Za-z0-9_$]/.test(source[i])) i += 1;
      tokens.push({ type: "ident", value: source.slice(start, i) });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      const start = i;
      i += 1;
      while (i < n && /[0-9a-fA-FxXoObBn._]/.test(source[i])) i += 1;
      tokens.push({ type: "number", value: source.slice(start, i) });
      continue;
    }
    // Multi-char comparison operators
    const three = source.slice(i, i + 3);
    if (three === "===" || three === "!==") {
      tokens.push({ type: "punct", value: three });
      i += 3;
      continue;
    }
    const two = source.slice(i, i + 2);
    if (two === "==" || two === "!=" || two === "<=" || two === ">=") {
      tokens.push({ type: "punct", value: two });
      i += 2;
      continue;
    }
    tokens.push({ type: "punct", value: ch });
    i += 1;
  }

  return tokens;
}

export function extractStaticHostFootprint(source) {
  const tokens = tokenizeJs(source);
  const sinks = new Map();
  const scaffolds = new Map();
  const inc = (map, key) => map.set(key, (map.get(key) ?? 0) + 1);

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok.type !== "ident") continue;

    const prev = i > 0 ? tokens[i - 1] : null;
    const isPropertyName = prev && prev.type === "punct" && prev.value === ".";

    if (tok.value === "debugger" && !isPropertyName) {
      inc(scaffolds, "antidebug.debugger");
      continue;
    }
    if (tok.value === "throw" && !isPropertyName) {
      inc(sinks, "control.throw");
      continue;
    }
    if (tok.value === "export" && !isPropertyName) {
      inc(sinks, "surface.esm_export");
      continue;
    }
    if (
      tok.value === "module" &&
      !isPropertyName &&
      tokens[i + 1]?.value === "." &&
      tokens[i + 2]?.value === "exports"
    ) {
      inc(sinks, "surface.cjs_exports");
      continue;
    }
    if (HOST_GLOBAL_CALLS.has(tok.value) && !isPropertyName) {
      const next = tokens[i + 1];
      if (next && next.type === "punct" && next.value === "(") {
        inc(sinks, `host.${tok.value}`);
        continue;
      }
    }
    if (HOST_MEMBER_ROOTS.has(tok.value) && !isPropertyName) {
      const chain = [tok.value];
      let j = i + 1;
      while (j + 1 < tokens.length) {
        if (tokens[j].value === "." && tokens[j + 1].type === "ident") {
          chain.push(tokens[j + 1].value);
          j += 2;
        } else if (
          tokens[j].value === "[" &&
          tokens[j + 1].type === "string" &&
          tokens[j + 2]?.value === "]"
        ) {
          chain.push(tokens[j + 1].value);
          j += 3;
        } else {
          break;
        }
      }
      if (chain.length >= 2) {
        const key = `host.${chain.slice(0, 3).join(".")}`;
        const afterChain = tokens[j];
        if (
          chain[0] === "console" &&
          afterChain?.value === "=" &&
          !SCAFFOLD_CONSOLE_METHODS.has(chain[1])
        ) {
          inc(scaffolds, "antidebug.console_hijack");
        } else {
          inc(sinks, key);
        }
        i = j - 1;
      }
    }
  }

  return {
    sinks: Object.fromEntries([...sinks.entries()].sort()),
    scaffolds: Object.fromEntries([...scaffolds.entries()].sort()),
  };
}

export function diffStaticHostFootprint(origFp, deobfFp, { allowConsoleDrop = false } = {}) {
  const dropped = [];
  const revealed = [];
  const allKeys = new Set([
    ...Object.keys(origFp.sinks),
    ...Object.keys(deobfFp.sinks),
  ]);

  for (const key of [...allKeys].sort()) {
    const before = origFp.sinks[key] ?? 0;
    const after = deobfFp.sinks[key] ?? 0;
    if (after < before) {
      if (allowConsoleDrop && key.startsWith("host.console.")) continue;
      dropped.push({ sink: key, before, after, delta: after - before });
    } else if (after > before) {
      revealed.push({ sink: key, before, after, delta: after - before });
    }
  }

  return { ok: dropped.length === 0, dropped, revealed };
}

// =============================================================================
// Layer 4 (V4): Token/AST-Seeded Constant Extraction for Export Fuzzing
// =============================================================================

const CMP_OPS = new Set(["===", "!==", "==", "!=", "<", ">", "<=", ">="]);
const IGNORED_CMP_STRINGS = new Set([
  "undefined",
  "object",
  "string",
  "number",
  "boolean",
  "function",
  "symbol",
  "bigint",
]);

/**
 * Extracts literal comparison constants (strings, numbers, and `obj.prop === val`
 * pairs) from source tokens so exported-function probing automatically discovers
 * hidden magic-value branches without hardcoded vectors.
 */
export function extractSeedVectorsFromSource(...sources) {
  const strSeeds = new Set();
  const numSeeds = new Set();
  const propSeeds = new Map(); // propName -> Set(values)

  for (const src of sources) {
    if (!src) continue;
    const tokens = tokenizeJs(src);
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];

      // `case "foo":` or `case 42:`
      if (tok.type === "ident" && tok.value === "case" && i + 1 < tokens.length) {
        const next = tokens[i + 1];
        if (next.type === "string" && next.value.length > 0 && next.value.length <= 32) {
          if (!IGNORED_CMP_STRINGS.has(next.value)) strSeeds.add(next.value);
        } else if (next.type === "number") {
          const val = Number(next.value);
          if (Number.isFinite(val)) numSeeds.add(val);
        }
        continue;
      }

      // `<lhs> <cmpOp> <literal>` or `<literal> <cmpOp> <rhs>`
      if (tok.type === "punct" && CMP_OPS.has(tok.value)) {
        const left = i > 0 ? tokens[i - 1] : null;
        const right = i + 1 < tokens.length ? tokens[i + 1] : null;
        let litVal = undefined;
        let propName = null;

        if (right && right.type === "string" && right.value.length > 0 && right.value.length <= 32) {
          if (!IGNORED_CMP_STRINGS.has(right.value)) {
            litVal = right.value;
            strSeeds.add(litVal);
          }
          if (i >= 3 && tokens[i - 2]?.value === "." && left?.type === "ident") {
            propName = left.value;
          }
        } else if (right && right.type === "number") {
          const val = Number(right.value);
          if (Number.isFinite(val)) {
            litVal = val;
            numSeeds.add(val);
            if (i >= 3 && tokens[i - 2]?.value === "." && left?.type === "ident") {
              propName = left.value;
            }
          }
        } else if (left && left.type === "string" && left.value.length > 0 && left.value.length <= 32) {
          if (!IGNORED_CMP_STRINGS.has(left.value)) {
            litVal = left.value;
            strSeeds.add(litVal);
          }
        } else if (left && left.type === "number") {
          const val = Number(left.value);
          if (Number.isFinite(val)) {
            litVal = val;
            numSeeds.add(val);
          }
        }

        if (propName && litVal !== undefined && propName !== "length" && propName !== "status") {
          if (!propSeeds.has(propName)) propSeeds.set(propName, new Set());
          propSeeds.get(propName).add(litVal);
        }
      }
    }
  }

  const vectors = [
    [0],
    [1],
    [-1],
    [42],
    [""],
    ["guest"],
    ["admin"],
    [null],
  ];
  const seen = new Set(vectors.map((v) => JSON.stringify(v)));
  const addVec = (vec) => {
    const key = JSON.stringify(vec);
    if (!seen.has(key)) {
      seen.add(key);
      vectors.push(vec);
    }
  };

  let strCount = 0;
  for (const s of [...strSeeds].sort()) {
    if (strCount >= 12) break;
    addVec([s]);
    strCount += 1;
  }

  let numCount = 0;
  for (const num of [...numSeeds].sort((a, b) => a - b)) {
    if (numCount >= 12) break;
    addVec([num]);
    addVec([num + 1]);
    numCount += 1;
  }

  // Synthesize object inputs for observed `obj.prop === literal` checks
  const propKeys = [...propSeeds.keys()].sort().slice(0, 6);
  for (const pk of propKeys) {
    const vals = [...propSeeds.get(pk)].slice(0, 4);
    for (const v of vals) {
      addVec([{ [pk]: v }]);
    }
  }
  if (propKeys.length >= 2) {
    const combo = {};
    for (const pk of propKeys) {
      combo[pk] = [...propSeeds.get(pk)][0];
    }
    addVec([combo]);
  }

  return vectors;
}

// =============================================================================
// Layer 2 & 3: Deterministic Async-Aware Workflow Sandbox + Export Prober
// =============================================================================

async function flushMicrotasks(rounds = 24) {
  for (let i = 0; i < rounds; i += 1) {
    await Promise.resolve();
  }
}

let sandboxRunCounter = 0;

export async function runWorkflowSandbox(
  source,
  {
    filename = "script.js",
    seed = 1337,
    timeoutMs = 5000,
    maxTimerTicks = 64,
    maxEvents = 10000,
    enableProbe = true,
    probeVectors = null,
    collectCoverage = false,
  } = {},
) {
  const trace = [];
  const stdout = [];
  const stderr = [];
  const unhandledRejections = [];
  const rand = mulberry32(seed);
  let virtualTimeMs = 1700000000000;
  let perfMs = 100.0;
  let elCounter = 0;
  let nextTimerId = 1;
  let timerSeq = 0;
  const timers = [];

  const record = (kind, detail) => {
    if (trace.length < maxEvents) {
      trace.push({ kind, detail });
    }
  };

  function makeElement(tag) {
    const id = ++elCounter;
    const attrs = new Map();
    const children = [];
    const el = {
      tagName: String(tag).toUpperCase(),
      nodeName: String(tag).toUpperCase(),
      style: {},
      dataset: {},
      textContent: "",
      innerHTML: "",
      classList: {
        add: (...cls) => record("dom.classList.add", `${tag}#${id}:${cls.join(",")}`),
        remove: (...cls) => record("dom.classList.remove", `${tag}#${id}:${cls.join(",")}`),
      },
      childNodes: children,
      children,
      parentElement: null,
      parentNode: null,
      setAttribute(k, v) {
        attrs.set(String(k), String(v));
        record("dom.setAttribute", `${tag}#${id}:${k}=${v}`);
      },
      getAttribute(k) {
        const val = attrs.has(String(k)) ? attrs.get(String(k)) : null;
        record("dom.getAttribute", `${tag}#${id}:${k}`);
        return val;
      },
      appendChild(child) {
        children.push(child);
        if (child && typeof child === "object") {
          child.parentElement = el;
          child.parentNode = el;
        }
        record("dom.appendChild", `${tag}#${id}`);
        return child;
      },
      append(...nodes) {
        for (const n of nodes) el.appendChild(n);
      },
      removeChild(child) {
        const idx = children.indexOf(child);
        if (idx >= 0) children.splice(idx, 1);
        record("dom.removeChild", `${tag}#${id}`);
        return child;
      },
      addEventListener(ev) {
        record("dom.addEventListener", `${tag}#${id}:${ev}`);
      },
      removeEventListener(ev) {
        record("dom.removeEventListener", `${tag}#${id}:${ev}`);
      },
      querySelector(sel) {
        record("dom.querySelector", `${tag}#${id}:${sel}`);
        return null;
      },
      querySelectorAll(sel) {
        record("dom.querySelectorAll", `${tag}#${id}:${sel}`);
        return [];
      },
      getBoundingClientRect() {
        record("dom.getBoundingClientRect", `${tag}#${id}`);
        return { top: 0, left: 0, width: 100, height: 100, right: 100, bottom: 100 };
      },
      getContext(kind) {
        record("canvas.getContext", `${tag}#${id}:${kind}`);
        return new Proxy(
          {},
          {
            get(_t, prop) {
              return (...a) => {
                record(
                  "canvas.call",
                  `${String(prop)}(${a.map((x) => summarizeValue(x)).join(",")})`,
                );
                if (prop === "getImageData") return { data: new Uint8Array(16) };
                if (prop === "measureText") return { width: 42 };
                return undefined;
              };
            },
          },
        );
      },
      toDataURL(type) {
        record("canvas.toDataURL", `${tag}#${id}:${type ?? ""}`);
        return "data:image/png;base64,AAAA";
      },
    };
    return el;
  }

  const body = makeElement("body");
  const head = makeElement("head");
  const documentElement = makeElement("html");
  documentElement.appendChild(head);
  documentElement.appendChild(body);
  // Clear synthetic DOM wiring events so trace starts clean for target code
  trace.length = 0;

  let cookieJar = "";
  const documentShim = {
    body,
    head,
    documentElement,
    get cookie() {
      record("document.cookie.get", cookieJar);
      return cookieJar;
    },
    set cookie(val) {
      cookieJar = String(val);
      record("document.cookie.set", cookieJar);
    },
    referrer: "",
    title: "",
    readyState: "complete",
    createElement(tag) {
      record("document.createElement", String(tag));
      return makeElement(tag);
    },
    getElementById(id) {
      record("document.getElementById", String(id));
      return null;
    },
    querySelector(sel) {
      record("document.querySelector", String(sel));
      return null;
    },
    querySelectorAll(sel) {
      record("document.querySelectorAll", String(sel));
      return [];
    },
    addEventListener(ev) {
      record("document.addEventListener", String(ev));
    },
  };

  function makeStorage(name) {
    const map = new Map();
    return {
      _map: map,
      getItem(k) {
        record(`${name}.getItem`, String(k));
        return map.has(String(k)) ? map.get(String(k)) : null;
      },
      setItem(k, v) {
        record(`${name}.setItem`, `${k}=${v}`);
        map.set(String(k), String(v));
      },
      removeItem(k) {
        record(`${name}.removeItem`, String(k));
        map.delete(String(k));
      },
      clear() {
        record(`${name}.clear`, "");
        map.clear();
      },
    };
  }

  const localStorageShim = makeStorage("localStorage");
  const sessionStorageShim = makeStorage("sessionStorage");

  const deterministicMath = Object.create(Math);
  deterministicMath.random = () => {
    const v = rand();
    record("Math.random", v.toFixed(12));
    return v;
  };

  const RealDate = Date;
  function DeterministicDate(...a) {
    if (!(this instanceof DeterministicDate)) {
      return new RealDate(virtualTimeMs).toString();
    }
    if (a.length === 0) {
      virtualTimeMs += 1;
      return new RealDate(virtualTimeMs);
    }
    return new RealDate(...a);
  }
  DeterministicDate.now = () => {
    virtualTimeMs += 1;
    record("Date.now", String(virtualTimeMs));
    return virtualTimeMs;
  };
  DeterministicDate.parse = RealDate.parse;
  DeterministicDate.UTC = RealDate.UTC;
  DeterministicDate.prototype = RealDate.prototype;

  const consoleShim = {
    log: (...a) => {
      const line = a.map((v) => (typeof v === "string" ? v : summarizeValue(v))).join(" ");
      stdout.push(line);
      record("console.log", line);
    },
    warn: (...a) => {
      const line = a.map((v) => (typeof v === "string" ? v : summarizeValue(v))).join(" ");
      stderr.push(line);
      record("console.warn", line);
    },
    error: (...a) => {
      const line = a.map((v) => (typeof v === "string" ? v : summarizeValue(v))).join(" ");
      stderr.push(line);
      record("console.error", line);
    },
    info: (...a) => record("console.info", a.map((v) => summarizeValue(v)).join(" ")),
    debug: (...a) => record("console.debug", a.map((v) => summarizeValue(v)).join(" ")),
    trace: (...a) => record("console.trace", a.map((v) => summarizeValue(v)).join(" ")),
    table: (...a) => record("console.table", a.map((v) => summarizeValue(v)).join(" ")),
    exception: (...a) => record("console.exception", a.map((v) => summarizeValue(v)).join(" ")),
  };

  class DeterministicXHR {
    open(method, url) {
      this._method = String(method);
      this._url = String(url);
      record("xhr.open", `${this._method} ${this._url}`);
    }
    setRequestHeader(k, v) {
      record("xhr.setRequestHeader", `${k}:${v}`);
    }
    send(bodyData) {
      record("xhr.send", `${this._method ?? ""} ${this._url ?? ""} ${summarizeValue(bodyData)}`);
    }
  }

  class DeterministicWebSocket {
    constructor(url) {
      this.url = String(url);
      this.readyState = 1;
      record("ws.connect", this.url);
    }
    send(data) {
      record("ws.send", `${this.url}:${summarizeValue(data)}`);
    }
    close(code = 1000) {
      this.readyState = 3;
      record("ws.close", `${this.url}:${code}`);
    }
  }

  const processShim = {
    exitCode: 0,
    env: {},
    argv: ["node", filename],
    platform: "linux",
    version: "v20.0.0",
    nextTick(fn, ...args) {
      record("process.nextTick", fn?.name || "anon");
      Promise.resolve().then(() => fn(...args));
    },
  };

  const moduleObj = { exports: {} };

  const makeExtStorageArea = (areaName) => {
    const store = new Map();
    return {
      get(keys, cb) {
        record(`webext.storage.${areaName}.get`, summarizeValue(keys));
        const res = {};
        if (typeof keys === "string") {
          if (store.has(keys)) res[keys] = store.get(keys);
        } else if (Array.isArray(keys)) {
          for (const k of keys) if (store.has(k)) res[k] = store.get(k);
        } else if (keys && typeof keys === "object") {
          for (const [k, def] of Object.entries(keys)) res[k] = store.has(k) ? store.get(k) : def;
        } else {
          for (const [k, v] of store.entries()) res[k] = v;
        }
        if (typeof cb === "function") cb(res);
        return Promise.resolve(res);
      },
      set(items, cb) {
        record(`webext.storage.${areaName}.set`, summarizeValue(items));
        if (items && typeof items === "object") {
          for (const [k, v] of Object.entries(items)) store.set(k, v);
        }
        if (typeof cb === "function") cb();
        return Promise.resolve();
      },
      remove(keys, cb) {
        record(`webext.storage.${areaName}.remove`, summarizeValue(keys));
        for (const k of Array.isArray(keys) ? keys : [keys]) store.delete(k);
        if (typeof cb === "function") cb();
        return Promise.resolve();
      },
    };
  };
  const makeEventTarget = (eventName) => ({
    addListener(fn) {
      record(`webext.${eventName}.addListener`, fn?.name || "anon");
    },
    removeListener(fn) {
      record(`webext.${eventName}.removeListener`, fn?.name || "anon");
    },
    hasListener() {
      return false;
    },
  });
  const webextShim = {
    runtime: {
      id: "deterministic-ext-id",
      getManifest: () => ({ manifest_version: 3, name: "MockExt", version: "1.0.0" }),
      getURL: (p) => {
        record("webext.runtime.getURL", String(p));
        return `chrome-extension://deterministic-ext-id/${String(p).replace(/^\/+/, "")}`;
      },
      sendMessage: (msg, cb) => {
        record("webext.runtime.sendMessage", summarizeValue(msg));
        if (typeof cb === "function") cb(undefined);
        return Promise.resolve(undefined);
      },
      connect: (info) => {
        record("webext.runtime.connect", summarizeValue(info));
        return {
          name: info?.name || "",
          postMessage: (m) => record("webext.port.postMessage", summarizeValue(m)),
          disconnect: () => record("webext.port.disconnect", ""),
          onMessage: makeEventTarget("port.onMessage"),
          onDisconnect: makeEventTarget("port.onDisconnect"),
        };
      },
      onMessage: makeEventTarget("runtime.onMessage"),
      onConnect: makeEventTarget("runtime.onConnect"),
      onInstalled: makeEventTarget("runtime.onInstalled"),
    },
    storage: {
      local: makeExtStorageArea("local"),
      sync: makeExtStorageArea("sync"),
      session: makeExtStorageArea("session"),
      onChanged: makeEventTarget("storage.onChanged"),
    },
    tabs: {
      query: (q, cb) => {
        record("webext.tabs.query", summarizeValue(q));
        const res = [{ id: 1, url: "https://example.test/", active: true }];
        if (typeof cb === "function") cb(res);
        return Promise.resolve(res);
      },
      sendMessage: (tabId, msg, cb) => {
        record("webext.tabs.sendMessage", `${tabId}:${summarizeValue(msg)}`);
        if (typeof cb === "function") cb(undefined);
        return Promise.resolve(undefined);
      },
      create: (props, cb) => {
        record("webext.tabs.create", summarizeValue(props));
        const tab = { id: 2, url: props?.url || "about:blank" };
        if (typeof cb === "function") cb(tab);
        return Promise.resolve(tab);
      },
      onUpdated: makeEventTarget("tabs.onUpdated"),
    },
    cookies: {
      getAll: (details, cb) => {
        record("webext.cookies.getAll", summarizeValue(details));
        if (typeof cb === "function") cb([]);
        return Promise.resolve([]);
      },
      get: (details, cb) => {
        record("webext.cookies.get", summarizeValue(details));
        if (typeof cb === "function") cb(null);
        return Promise.resolve(null);
      },
      set: (details, cb) => {
        record("webext.cookies.set", summarizeValue(details));
        if (typeof cb === "function") cb(details);
        return Promise.resolve(details);
      },
    },
    scripting: {
      executeScript: (injection, cb) => {
        record("webext.scripting.executeScript", summarizeValue(injection));
        if (typeof cb === "function") cb([]);
        return Promise.resolve([]);
      },
    },
    alarms: {
      create: (name, info) => record("webext.alarms.create", `${name}:${summarizeValue(info)}`),
      onAlarm: makeEventTarget("alarms.onAlarm"),
    },
  };

  const sandbox = {
    console: consoleShim,
    chrome: webextShim,
    browser: webextShim,
    Math: deterministicMath,
    Date: DeterministicDate,
    performance: {
      now: () => {
        perfMs += 0.5;
        record("performance.now", perfMs.toFixed(1));
        return perfMs;
      },
    },
    document: documentShim,
    localStorage: localStorageShim,
    sessionStorage: sessionStorageShim,
    XMLHttpRequest: DeterministicXHR,
    WebSocket: DeterministicWebSocket,
    navigator: {
      userAgent: "Mozilla/5.0 (DeterministicTest)",
      language: "en-US",
      languages: ["en-US"],
      platform: "Linux x86_64",
      hardwareConcurrency: 4,
    },
    location: {
      href: "https://example.test/",
      origin: "https://example.test",
      protocol: "https:",
      host: "example.test",
      hostname: "example.test",
      pathname: "/",
      search: "",
      hash: "",
    },
    crypto: {
      getRandomValues(arr) {
        for (let i = 0; i < arr.length; i += 1) arr[i] = Math.floor(rand() * 256);
        record("crypto.getRandomValues", `len=${arr.length}`);
        return arr;
      },
      subtle: {
        digest(alg, data) {
          const bytes =
            data instanceof Uint8Array
              ? data
              : ArrayBuffer.isView(data)
                ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
                : new Uint8Array(data);
          record("crypto.subtle.digest", `${summarizeValue(alg)}:${summarizeValue(bytes)}`);
          const hash = crypto.createHash("sha256").update(bytes).digest();
          return Promise.resolve(
            hash.buffer.slice(hash.byteOffset, hash.byteOffset + hash.byteLength),
          );
        },
      },
    },
    fetch(url, opts) {
      record("fetch", `${String(url)} ${summarizeValue(opts)}`);
      return Promise.resolve({
        ok: true,
        status: 200,
        text: () => Promise.resolve('{"ok":true}'),
        json: () => Promise.resolve({ ok: true }),
        arrayBuffer: () => Promise.resolve(new ArrayBuffer(0)),
      });
    },
    setTimeout(fn, ms = 0, ...args) {
      const id = nextTimerId++;
      const delay = Math.max(0, Number(ms) || 0);
      record("setTimeout", `ms=${delay}`);
      if (typeof fn === "function") {
        timers.push({
          id,
          dueAt: virtualTimeMs + delay,
          seq: timerSeq++,
          fn,
          args,
          interval: null,
          cancelled: false,
          ticks: 0,
        });
      }
      return id;
    },
    clearTimeout(id) {
      record("clearTimeout", `id=${id}`);
      const t = timers.find((x) => x.id === id);
      if (t) t.cancelled = true;
    },
    setInterval(fn, ms = 0, ...args) {
      const id = nextTimerId++;
      const delay = Math.max(1, Number(ms) || 1);
      record("setInterval", `ms=${delay}`);
      if (typeof fn === "function") {
        timers.push({
          id,
          dueAt: virtualTimeMs + delay,
          seq: timerSeq++,
          fn,
          args,
          interval: delay,
          cancelled: false,
          ticks: 0,
        });
      }
      return id;
    },
    clearInterval(id) {
      record("clearInterval", `id=${id}`);
      const t = timers.find((x) => x.id === id);
      if (t) t.cancelled = true;
    },
    queueMicrotask(fn) {
      record("queueMicrotask", fn?.name || "anon");
      if (typeof fn === "function") Promise.resolve().then(() => fn());
    },
    atob: (s) => Buffer.from(String(s), "base64").toString("binary"),
    btoa: (s) => Buffer.from(String(s), "binary").toString("base64"),
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    Uint8Array,
    Int8Array,
    Uint16Array,
    Uint32Array,
    Int32Array,
    Float32Array,
    Float64Array,
    ArrayBuffer,
    DataView,
    Buffer,
    WebAssembly,
    process: processShim,
    module: moduleObj,
    exports: moduleObj.exports,
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.global = sandbox;
  sandbox.globalThis = sandbox;

  const context = vm.createContext(sandbox);

  let covSession = null;
  const scriptUrl = `neon-diff-trace://run-${++sandboxRunCounter}/${filename}`;
  if (collectCoverage) {
    covSession = new inspector.Session();
    covSession.connect();
    await new Promise((resolve, reject) =>
      covSession.post("Profiler.enable", (err) => (err ? reject(err) : resolve())),
    );
    await new Promise((resolve, reject) =>
      covSession.post(
        "Profiler.startPreciseCoverage",
        { callCount: true, detailed: true },
        (err) => (err ? reject(err) : resolve()),
      ),
    );
  }

  const onUnhandled = (reason) => {
    const msg =
      reason && typeof reason === "object"
        ? `${reason.name || "Error"}: ${reason.message || String(reason)}`
        : String(reason);
    unhandledRejections.push(msg);
  };
  process.on("unhandledRejection", onUnhandled);

  let status = "ok";
  let error = null;
  let result = undefined;
  let timerTicksExecuted = 0;

  try {
    result = vm.runInContext(source, context, { filename: scriptUrl, timeout: timeoutMs });
    await flushMicrotasks();

    while (timerTicksExecuted < maxTimerTicks) {
      const active = timers.filter((t) => !t.cancelled);
      if (active.length === 0) break;
      active.sort((a, b) => a.dueAt - b.dueAt || a.seq - b.seq);
      const next = active[0];
      virtualTimeMs = Math.max(virtualTimeMs, next.dueAt);
      timerTicksExecuted += 1;

      if (next.interval !== null) {
        next.ticks += 1;
        if (next.ticks >= 4) {
          next.cancelled = true;
        } else {
          next.dueAt = virtualTimeMs + next.interval;
        }
      } else {
        next.cancelled = true;
      }

      try {
        next.fn(...next.args);
      } catch (err) {
        status = "error";
        error = err && typeof err === "object" ? `${err.name}: ${err.message}` : String(err);
        break;
      }
      await flushMicrotasks();
    }
  } catch (err) {
    status = "error";
    error = err && typeof err === "object" ? `${err.name}: ${err.message}` : String(err);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }

  const probeResults = [];
  if (enableProbe) {
    const exportedFns = [];
    if (typeof moduleObj.exports === "function") {
      exportedFns.push(["default", moduleObj.exports]);
    } else if (moduleObj.exports && typeof moduleObj.exports === "object") {
      for (const k of Object.keys(moduleObj.exports).sort()) {
        if (typeof moduleObj.exports[k] === "function") {
          exportedFns.push([k, moduleObj.exports[k]]);
        }
      }
    }

    const vectors = probeVectors ?? extractSeedVectorsFromSource(source);
    for (const [fnName, fn] of exportedFns) {
      const fnVectors =
        typeof vectors === "object" && !Array.isArray(vectors)
          ? (vectors[fnName] ?? extractSeedVectorsFromSource(source))
          : vectors;
      for (let vi = 0; vi < fnVectors.length; vi += 1) {
        const callArgs = fnVectors[vi];
        const traceStart = trace.length;
        let probeStatus = "ok";
        let probeValue = "undefined";
        try {
          const ret = await fn(...callArgs);
          await flushMicrotasks(8);
          probeValue = summarizeValue(ret);
        } catch (err) {
          probeStatus = "throw";
          probeValue =
            err && typeof err === "object" ? `${err.name}: ${err.message}` : String(err);
        }
        probeResults.push({
          fn: fnName,
          vectorIndex: vi,
          args: summarizeValue(callArgs),
          status: probeStatus,
          value: probeValue,
          deltaTrace: trace.slice(traceStart),
        });
      }
    }
  }

  let coverage = null;
  if (covSession) {
    const covResult = await new Promise((resolve, reject) =>
      covSession.post("Profiler.takePreciseCoverage", (err, res) =>
        err ? reject(err) : resolve(res),
      ),
    );
    await new Promise((resolve) => covSession.post("Profiler.stopPreciseCoverage", () => resolve()));
    covSession.disconnect();

    const scriptCov = (covResult?.result ?? []).find((s) => s.url === scriptUrl);
    if (scriptCov) {
      let totalRanges = 0;
      let executedRanges = 0;
      const totalFunctions = scriptCov.functions.length;
      let executedFunctions = 0;
      for (const fn of scriptCov.functions) {
        if (fn.ranges.some((r) => r.count > 0)) executedFunctions += 1;
        for (const r of fn.ranges) {
          totalRanges += 1;
          if (r.count > 0) executedRanges += 1;
        }
      }
      coverage = {
        totalFunctions,
        executedFunctions,
        totalRanges,
        executedRanges,
      };
    }
  }

  return {
    status,
    error,
    exitCode: processShim.exitCode,
    unhandledRejections,
    stdout,
    stderr,
    exports: summarizeValue(moduleObj.exports),
    exportKeys:
      moduleObj.exports && typeof moduleObj.exports === "object"
        ? Object.keys(moduleObj.exports).sort()
        : typeof moduleObj.exports === "function"
          ? ["default"]
          : [],
    result: summarizeValue(result),
    localStorageState: Object.fromEntries([...localStorageShim._map.entries()].sort()),
    cookie: cookieJar,
    timerTicksExecuted,
    trace,
    probeResults,
    coverage,
  };
}

// =============================================================================
// Combined Multi-Layer Equivalence Comparator
// =============================================================================

export async function compareWorkflows(origSource, deobfSource, options = {}) {
  const {
    origName = "original.js",
    deobfName = "deobfuscated.js",
    seed = 1337,
    seeds = null,
    timeoutMs = 5000,
    staticFootprint = true,
    allowConsoleDrop = false,
    enableProbe = true,
    probeVectors = null,
    collectCoverage = false,
  } = options;

  const seedList = Array.isArray(seeds) && seeds.length > 0 ? seeds : [seed];
  const findings = [];
  let origStatic = null;
  let deobfStatic = null;

  if (staticFootprint) {
    origStatic = extractStaticHostFootprint(origSource);
    deobfStatic = extractStaticHostFootprint(deobfSource);
    const staticDiff = diffStaticHostFootprint(origStatic, deobfStatic, { allowConsoleDrop });
    if (!staticDiff.ok) {
      findings.push({
        layer: "L1:static-host-footprint",
        field: "dropped_host_sinks",
        detail: staticDiff.dropped,
      });
    }
  }

  const sharedVectors = enableProbe
    ? (probeVectors ?? extractSeedVectorsFromSource(origSource, deobfSource))
    : null;

  let firstSummary = null;
  for (let si = 0; si < seedList.length; si += 1) {
    const curSeed = seedList[si];
    const origRun = await runWorkflowSandbox(origSource, {
      filename: origName,
      seed: curSeed,
      timeoutMs,
      enableProbe,
      probeVectors: sharedVectors,
      collectCoverage: collectCoverage && si === 0,
    });
    const deobfRun = await runWorkflowSandbox(deobfSource, {
      filename: deobfName,
      seed: curSeed,
      timeoutMs,
      enableProbe,
      probeVectors: sharedVectors,
      collectCoverage: collectCoverage && si === 0,
    });

    const origTopLen =
      origRun.probeResults.length > 0
        ? origRun.trace.length -
          origRun.probeResults.reduce((s, p) => s + p.deltaTrace.length, 0)
        : origRun.trace.length;
    const deobfTopLen =
      deobfRun.probeResults.length > 0
        ? deobfRun.trace.length -
          deobfRun.probeResults.reduce((s, p) => s + p.deltaTrace.length, 0)
        : deobfRun.trace.length;

    if (!firstSummary) {
      firstSummary = {
        seeds: seedList,
        origEvents: origTopLen,
        deobfEvents: deobfTopLen,
        origTimers: origRun.timerTicksExecuted,
        deobfTimers: deobfRun.timerTicksExecuted,
        origProbes: origRun.probeResults.length,
        deobfProbes: deobfRun.probeResults.length,
        origScaffolds: origStatic?.scaffolds ?? {},
        deobfScaffolds: deobfStatic?.scaffolds ?? {},
        origCoverage: origRun.coverage,
        deobfCoverage: deobfRun.coverage,
        status: origRun.status,
        consoleLines: origRun.stdout.length,
      };
    }

    const seedTag = seedList.length > 1 ? ` (seed=${curSeed})` : "";

    if (origRun.status !== deobfRun.status || origRun.error !== deobfRun.error) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `completion_status${seedTag}`,
        original: `${origRun.status}${origRun.error ? ` (${origRun.error})` : ""}`,
        deobfuscated: `${deobfRun.status}${deobfRun.error ? ` (${deobfRun.error})` : ""}`,
      });
    }
    if (origRun.exitCode !== deobfRun.exitCode) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `exit_code${seedTag}`,
        original: origRun.exitCode,
        deobfuscated: deobfRun.exitCode,
      });
    }
    if (JSON.stringify(origRun.unhandledRejections) !== JSON.stringify(deobfRun.unhandledRejections)) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `unhandled_rejections${seedTag}`,
        original: origRun.unhandledRejections,
        deobfuscated: deobfRun.unhandledRejections,
      });
    }
    if (JSON.stringify(origRun.stdout) !== JSON.stringify(deobfRun.stdout)) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `stdout${seedTag}`,
        original: origRun.stdout,
        deobfuscated: deobfRun.stdout,
      });
    }
    if (JSON.stringify(origRun.exportKeys) !== JSON.stringify(deobfRun.exportKeys)) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `export_keys${seedTag}`,
        original: origRun.exportKeys,
        deobfuscated: deobfRun.exportKeys,
      });
    }
    if (JSON.stringify(origRun.localStorageState) !== JSON.stringify(deobfRun.localStorageState)) {
      findings.push({
        layer: "L2:dynamic-workflow",
        field: `localStorage_state${seedTag}`,
        original: origRun.localStorageState,
        deobfuscated: deobfRun.localStorageState,
      });
    }

    const maxTrace = Math.max(origTopLen, deobfTopLen);
    for (let i = 0; i < maxTrace; i += 1) {
      const a = i < origTopLen ? origRun.trace[i] : undefined;
      const b = i < deobfTopLen ? deobfRun.trace[i] : undefined;
      if (!a || !b || a.kind !== b.kind || a.detail !== b.detail) {
        findings.push({
          layer: "L2:dynamic-workflow",
          field: `trace[${i}]${seedTag}`,
          original: a ?? "<end of trace>",
          deobfuscated: b ?? "<end of trace>",
        });
        break;
      }
    }

    const maxProbes = Math.max(origRun.probeResults.length, deobfRun.probeResults.length);
    for (let i = 0; i < maxProbes; i += 1) {
      const a = origRun.probeResults[i];
      const b = deobfRun.probeResults[i];
      if (!a || !b) {
        findings.push({
          layer: "L3:export-probe",
          field: `probe[${i}]${seedTag}`,
          original: a ?? "<missing>",
          deobfuscated: b ?? "<missing>",
        });
        break;
      }
      const traceDiff = JSON.stringify(a.deltaTrace) !== JSON.stringify(b.deltaTrace);
      if (a.fn !== b.fn || a.status !== b.status || a.value !== b.value || traceDiff) {
        findings.push({
          layer: "L3:export-probe",
          field: `probe:${a.fn}(${a.args})${seedTag}`,
          original: { status: a.status, value: a.value, events: a.deltaTrace },
          deobfuscated: { status: b.status, value: b.value, events: b.deltaTrace },
        });
        break;
      }
    }

    if (findings.length > 0 && si > 0) break;
  }

  return {
    equivalent: findings.length === 0,
    identical: findings.length === 0,
    findings,
    layersTriggered: [...new Set(findings.map((f) => f.layer))],
    summary: firstSummary,
  };
}

// =============================================================================
// CLI Entry Point
// =============================================================================

async function main() {
  const args = process.argv.slice(2);
  let seed = 1337;
  let seeds = null;
  let timeoutMs = 5000;
  let jsonOut = false;
  let staticFootprint = true;
  let allowConsoleDrop = false;
  let enableProbe = true;
  let collectCoverage = false;
  const files = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--seed" && i + 1 < args.length) {
      seed = Number(args[++i]) | 0;
    } else if (arg === "--seeds" && i + 1 < args.length) {
      seeds = args[++i].split(",").map((s) => Number(s.trim()) | 0);
    } else if (arg === "--timeout" && i + 1 < args.length) {
      timeoutMs = Number(args[++i]);
    } else if (arg === "--no-static-footprint") {
      staticFootprint = false;
    } else if (arg === "--allow-console-drop") {
      allowConsoleDrop = true;
    } else if (arg === "--no-probe") {
      enableProbe = false;
    } else if (arg === "--coverage") {
      collectCoverage = true;
    } else if (arg === "--json") {
      jsonOut = true;
    } else if (arg === "--help" || arg === "-h") {
      writeOut(
        "Usage: node tools/diff-trace.mjs <original.js> <deobfuscated.js> [--seed 1337 | --seeds 1337,42] [--timeout 5000] [--no-static-footprint] [--allow-console-drop] [--no-probe] [--coverage] [--json]",
      );
      process.exit(0);
    } else {
      files.push(arg);
    }
  }

  if (files.length !== 2) {
    console.error("Usage: node tools/diff-trace.mjs <original.js> <deobfuscated.js> [options]");
    process.exit(2);
  }

  const [origPath, deobfPath] = files.map((p) => path.resolve(p));
  const origSource = fs.readFileSync(origPath, "utf8");
  const deobfSource = fs.readFileSync(deobfPath, "utf8");

  const report = await compareWorkflows(origSource, deobfSource, {
    origName: path.basename(origPath),
    deobfName: path.basename(deobfPath),
    seed,
    seeds,
    timeoutMs,
    staticFootprint,
    allowConsoleDrop,
    enableProbe,
    collectCoverage,
  });

  if (jsonOut) {
    writeOut(JSON.stringify(report, null, 2));
  } else if (report.equivalent) {
    const covNote =
      report.summary.origCoverage && report.summary.deobfCoverage
        ? `, cov=${report.summary.origCoverage.executedRanges}/${report.summary.origCoverage.totalRanges}->${report.summary.deobfCoverage.executedRanges}/${report.summary.deobfCoverage.totalRanges}`
        : "";
    writeOut(
      `IDENTICAL (${report.summary.origEvents} host event(s), ${report.summary.consoleLines} console line(s), ${report.summary.origTimers} timer tick(s), ${report.summary.origProbes} probe(s), status=${report.summary.status}${covNote})`,
    );
  } else {
    console.error(`DIVERGENCE (${report.findings.length} finding(s)):`);
    for (const f of report.findings) {
      console.error(`  [${f.layer}] ${f.field}: ${JSON.stringify(f)}`);
    }
  }

  process.exit(report.equivalent ? 0 : 1);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(2);
  });
}
