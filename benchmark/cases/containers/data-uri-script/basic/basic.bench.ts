import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/data-uri-script/basic",
  suite: "families",
  category: "container",
  pipeline: [{ tool: "data-uri-loader", preset: "base64-js" }],
  difficulty: "medium",
  tags: ["t11-metaprog","data-uri","extract"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  expectedOutputFiles: [{ path: "embedded/script_0.js", mustContain: "data-uri:42" }],
});
