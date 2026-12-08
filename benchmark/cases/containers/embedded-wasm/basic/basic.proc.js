// Minimal valid WASM module exporting add(i32, i32) -> i32
const wasmB64 = "AGFzbQEAAAABBwFgAn9/AX8DAgEABwcBA2FkZAAACgkBBwAgACABags=";
const bytes = Uint8Array.from(atob(wasmB64), (c) => c.charCodeAt(0));
const mod = new WebAssembly.Module(bytes);
const inst = new WebAssembly.Instance(mod);
console.log("wasm-add:" + inst.exports.add(17, 25));
