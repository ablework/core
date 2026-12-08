import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/metro/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "metro", preset: "react-native" }],
  difficulty: "medium",
  tags: ["metro","react-native","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  bundler: { minModules: 2 },
});
