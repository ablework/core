import { spawnSync } from "node:child_process";
import { writeOut } from "../src/io";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BENCH_ROOT = path.resolve(import.meta.dir, "..");
const CORPUS_ROOT = path.join(BENCH_ROOT, "cases/obfuscators/javascript-obfuscator");
const SHARED_DIR = path.join(CORPUS_ROOT, "_shared");
const SRC_DIR = path.join(SHARED_DIR, "src");
const CONFIGS_DIR = path.join(SHARED_DIR, "configs");
const MANIFEST_PATH = path.join(SHARED_DIR, "corpus.json");
const SEED = 42;
const DEFAULT_OBFUSCATOR =
  process.env.JAVASCRIPT_OBFUSCATOR ||
  path.join(os.tmpdir(), "opencode", "jsbench", "node_modules", ".bin", "javascript-obfuscator");

function parseArgs(argv: string[]) {
  let obfuscator = DEFAULT_OBFUSCATOR;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--obfuscator" && argv[i + 1]) obfuscator = argv[++i];
    else if (a.startsWith("--obfuscator=")) obfuscator = a.slice(13);
  }
  return { obfuscator };
}

function sha256(text: string): string {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function main() {
  const { obfuscator } = parseArgs(Bun.argv.slice(2));
  if (!fs.existsSync(obfuscator)) {
    console.error(`obfuscator not found: ${obfuscator}`);
    console.error("set JAVASCRIPT_OBFUSCATOR or pass --obfuscator <path>");
    process.exit(1);
  }

  const oriFiles = fs
    .readdirSync(SRC_DIR)
    .filter((n) => n.endsWith(".ori.js"))
    .sort();
  const configFiles = fs
    .readdirSync(CONFIGS_DIR)
    .filter((n) => n.endsWith(".json"))
    .sort();

  const entries = [];
  for (const ori of oriFiles) {
    const baseStem = ori.replace(/\.ori\.js$/, "");
    for (const cfg of configFiles) {
      const configStem = cfg.replace(/\.json$/, "");
      const caseSlug = `${baseStem}-${configStem}`;
      const caseDir = path.join(CORPUS_ROOT, caseSlug);
      fs.mkdirSync(caseDir, { recursive: true });
      const outProc = path.join(caseDir, `${baseStem}.proc.js`);
      const res = spawnSync(
        obfuscator,
        [path.join(SRC_DIR, ori), "--output", outProc, "--config", path.join(CONFIGS_DIR, cfg)],
        { cwd: BENCH_ROOT, encoding: "utf8", timeout: 20_000, maxBuffer: 32 * 1024 * 1024 },
      );
      if (res.status !== 0) {
        console.error(`obfuscation failed for ${ori} + ${cfg}: ${res.stderr}`);
        process.exit(1);
      }
      const text = fs.readFileSync(outProc, "utf8");
      entries.push({
        file: `${caseSlug}/${baseStem}.proc.js`,
        base: `${baseStem}.js`,
        config: configStem,
        bytes: Buffer.byteLength(text),
        sha256: sha256(text),
        seed: SEED,
      });
    }
  }

  const manifest = {
    schema: 1,
    generator: "javascript-obfuscator",
    seed: SEED,
    bases: oriFiles.map((n) => `${n.replace(/\.ori\.js$/, "")}.js`),
    configs: configFiles.map((n) => n.replace(/\.json$/, "")),
    entries,
  };
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  writeOut(`Generated ${entries.length} corpus fixtures under ${CORPUS_ROOT}`);
}

main();
