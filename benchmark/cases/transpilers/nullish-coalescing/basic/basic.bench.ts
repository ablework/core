import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/nullish-coalescing/basic",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "es2019-nullish" }],
  difficulty: "low",
  tags: ["nullish-coalescing","untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["cfg.port ?? 8080", 't.name ?? "anonymous"'],
});
