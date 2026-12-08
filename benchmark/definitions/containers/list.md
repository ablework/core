# Containers, Hybrid Runtimes & Embedded Payloads

## What Are Containers & Hybrid Runtimes?

A **container** or **hybrid payload** wraps, embeds, or pairs JavaScript with non-plain-JS formats—archives, WebAssembly modules, HTML/SVG documents, images, polyglot files, or native binary trailers—so code executes across multiple isolated contexts or avoids single-file `.js` scanners.

### Why Containers Matter for `ablework/core`

- Real-world threats and modern applications rarely ship as a single `.js` file: MV3 browser extensions split logic across `manifest.json`, `background`, `content`, `offscreen`, `sandbox` HTML pages, DNR JSON rulesets, `_locales`, PNGs, and `.wasm`.
- Hybrid JS+WASM obfuscators (Wobfuscator, custom Rust/Emscripten crypto modules) hide string tables or core checks inside `.wasm` linear memory, requiring structural WASM lifting plus opt-in bounded `wasmi` evaluation (`--wasm-eval`).

---

## Container & Hybrid Format List

### 1. WebAssembly (WASM) Hybrids (`extract/wasm.rs`)

| Format / Feature | Structural Signature | Extraction & Analysis | `ablework/core` Support |
|---|---|---|---|
| **Embedded / Inline WASM** | `WebAssembly.instantiate(...)`, `new Uint8Array([...])`, Base64/hex literals, post-fold `eval::Machine` byte capture, standalone `.wasm` VFS files | `wasmparser` section parsing + `wasmprinter` WAT disassembly + Shannon entropy + pseudo-decompile summaries | Supported |
| **Toolchain Fingerprinting** | Custom `"producers"` section + import/export/data markers (`rust`, `emscripten`, `tinygo`, `assemblyscript`, `go`, `clang`) | Deterministic compiler/toolchain attribution | Supported |
| **WASM Indirect-Dispatch VMs** | Non-empty `elem` table (`elem_table_entries > 0`) + `call_indirect` (`indirect_call_count > 0`) | VM-pattern flagging in WASM artifact metadata | Supported |
| **Linear-Memory Decryptors** | Zero-import WASM init/decryptor exporting memory + functions | Bounded fuel/RAM (`16 MiB`) `wasmi` execution to extract decrypted UTF-8 strings | Supported (opt-in `--features wasm-eval` + `--wasm-eval`) |

### 2. Browser Extensions (`extract/webext.rs`, `extract/zip.rs`)

| Format / Surface | Structural Signature | Audit & Extraction Scope | `ablework/core` Support |
|---|---|---|---|
| **CRX2 / CRX3 & ZIP / XPI** | `Cr24` header (v2/v3) + ZIP central directory (`PK\x03\x04`) | Pure-Rust ZIP + DEFLATE/zlib/gzip (`extract/inflate.rs`) unpacking | Supported |
| **MV2 / MV3 Execution Worlds** | `manifest.json` (`background`, `content_scripts`, `action`/`browser_action`, `sandbox`, `offscreen`, `user_scripts`, `web_accessible_resources`) + runtime `offscreen.createDocument` | World tagging (`Background`, `Content`, `Popup`, `Offscreen`, `Sandbox`, `UserScripts`), per-script deobfuscation, sibling/inline `.map` | Supported |
| **Message-Bus & Sandbox Bridges** | `runtime.sendMessage`/`onMessage`, `tabs.sendMessage`, `postMessage` ↔ `addEventListener("message")` + dynamic sink | Cross-world `MessageBusEdge` & `SandboxEvalBridgeEdge` graph | Supported |
| **declarativeNetRequest (DNR)** | Static `rule_resources` JSON + runtime `updateDynamicRules`/`updateSessionRules` | Audits `modifyHeaders` (`remove`, `set`, `append`), CSP / `Content-Security-Policy-Report-Only` stripping | Supported |
| **Non-JS VFS Assets** | HTML inline `<script>`, PNG trailing bytes/EXIF, `_locales/*.json`, standalone `.wasm` | Virtual script extraction (`page.html#inline-N`) + asset anomaly scanning | Supported |

### 3. Embedded Documents, Polyglots & Binary Wrappers

| Container | Structural Signature | Extraction Behavior | `ablework/core` Support |
|---|---|---|---|
| **HTML & SVG Script / Canvas LSB** | `<script>` tags (skipping non-JS `type`), `<svg onload=...>`, Canvas `getImageData` RGB/RGBA LSB payloads | `extract/html.rs` (using `extract/inflate.rs`) | Supported |
| **File Polyglots** | `GIF89a`, JPEG (`FF D8`), PNG (`89 50 4E 47`), PDF (`%PDF`), HTML magic prefixes hiding trailing/embedded JS | `extract/polyglot.rs` magic carver | Supported |
| **`data:` URIs & Compressed Blobs** | `data:text/javascript;base64,...`, `import("data:...")`, gzipped/DEFLATE embedded JS blobs | `extract/data_uri.rs` + `eval::Machine` dynamic import | Supported |
| **Electron ASAR** | `asar` header JSON + concatenated app files, `preload` scripts, `ipcMain`/`ipcRenderer` edges | `crates/ext` + `crates/geist` Electron graph | Supported |
| **Bun SFE / `gtm.js`** | `\n---- Bun! ----\n` binary trailer; GTM `__macro`/`__tag`/`__predicates`/`__rules` | `extract/bun.rs`, `extract/gtm.rs` | Supported |
| **Node SEA / `pkg` / `nexe` / Deno ESZIP** | `NODE_SEA_BLOB`, snapshot VFS trailers, `d3n0l4nd` ESZIP | Future container extractors | Benchmark Target |

---

## Benchmark Dimensions (Planned for Containers)

1. **Extraction Completeness:** All embedded scripts, inline HTML blocks, `.wasm` artifacts, and non-JS payloads recovered cleanly.
2. **Cross-Boundary Graph Fidelity:** Accurate `MessageBusEdge`, `SandboxEvalBridgeEdge`, and `DnrHeaderAudit` records.
3. **Safety & Determinism:** Zero host filesystem/network writes, strict fuel/memory caps under `--wasm-eval`, and byte-identical manifest outputs.
