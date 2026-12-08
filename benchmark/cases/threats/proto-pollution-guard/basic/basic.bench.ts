import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "threats/proto-pollution-guard/basic",
  suite: "catalog",
  category: "threat",
  pipeline: [{ tool: "proto-pollution", preset: "cwe-1321-guard" }],
  difficulty: "medium",
  tags: ["cwe-1321", "prototype-pollution"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "testPollute", args: ["__proto__", { polluted: 1 }], expected: false },
    { fn: "testPollute", args: ["safeKey", 7], expected: true },
  ],
  mustContain: ['"__proto__"'],
  mustNotContain: ["_k"],
});
