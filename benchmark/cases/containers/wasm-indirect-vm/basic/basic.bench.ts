import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/wasm-indirect-vm/basic",
  suite: "catalog",
  category: "container",
  pipeline: [{ tool: "wasm", preset: "indirect-call-vm" }],
  difficulty: "high",
  tags: ["wasm", "call_indirect", "vm-container"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["WebAssembly.instantiate"],
});
