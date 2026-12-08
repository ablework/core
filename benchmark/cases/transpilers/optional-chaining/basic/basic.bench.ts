import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/optional-chaining/basic",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "es2019-optional-chaining" }],
  difficulty: "low",
  tags: ["optional-chaining","untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["user?.name", "t.profile?.avatar", "a?.[k]", "cb?.(1, 2)"],
});
