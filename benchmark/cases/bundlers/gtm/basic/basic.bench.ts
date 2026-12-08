import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/gtm/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "gtm", preset: "container-resource" }],
  difficulty: "low",
  tags: ["gtm","container","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["gtm_tag"],
});
