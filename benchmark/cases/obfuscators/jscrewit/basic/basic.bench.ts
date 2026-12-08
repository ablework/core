import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jscrewit/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "jscrewit", preset: "annexb-radix" }],
  difficulty: "medium",
  tags: ["jscrewit", "esolang", "annex-b"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["4h:ff:"],
});
