# Security Threats & Vulnerability / Sink Classes

## What Are Threat & Sink Classes?

A **threat class** (or **sink class**) defines the concrete malicious capability or security vulnerability that `ablework/core` (`crates/geist`, `crates/signal`, `crates/rules`, `crates/engine`, `crates/findings`) aims to detect accurately—both directly on plain JavaScript/extensions and *after* `crates/deobfuscate` removes obfuscation layers.

### Why Threat Definitions Matter for `ablework/core`

- Deobfuscation without threat-fidelity verification risks silently dropping critical security sinks (hence `verify::host_sinks` SHEFD tracking in `crates/deobfuscate`).
- Conversely, measuring **Vulnerability Detection Loss (VDL)** before vs. after deobfuscation proves whether `crates/deobfuscate` preserves real exploit chains and restores detection recall on obfuscated malware and vulnerable packages (SecBench.js-style evaluation).

---

## Threat & Sink Class Catalog

> See [`definitions/cwe/list.md`](../cwe/list.md) for full MITRE CWE abstractions, 2025 CWE Top 25 applicability, and `crates/geist` CWE coverage.

| Threat Class | Primary CWEs | Representative APIs, Sinks & Indicators | Target Crates | Key Risk / False-Positive Boundary |
|---|---|---|---|---|
| **Dynamic Code Execution & DOM XSS** | `CWE-79`, `CWE-94`, `CWE-1336` | `eval`, `Function`, `AsyncFunction`, `GeneratorFunction`, `setTimeout(str)`, `document.write`, `innerHTML`, `insertAdjacentHTML`, `import("data:...")` | `deobfuscate`, `signal`, `rules`, `geist` | Must distinguish literal/constant HTML templates vs user/network-tainted inputs; never drop live sinks during DCE (`SHEFD`). |
| **Credential, Cookie & Session Exfiltration** | `CWE-200`, `CWE-312`, `CWE-922`, `CWE-1004` | `document.cookie`, `localStorage`/`sessionStorage` reads, form password/card listeners (`input[type=password]`, `submit`) paired with `fetch`, `XMLHttpRequest`, `navigator.sendBeacon`, `WebSocket`, or `Image().src` beacons | `geist`, `signal`, `rules`, `vendor_splice` | Legitimate telemetry vs covert skimmer/exfil IIFEs spliced into vendor files. |
| **WebExtension Privilege Escalation & Spyware** | `CWE-284`, `CWE-276`, `CWE-346`, `CWE-693` | `chrome.cookies`, `chrome.webRequest` / `declarativeNetRequest` CSP/header removal, `chrome.tabs.executeScript` / `scripting.executeScript`, `chrome.history`, `Offscreen` + `SandboxEvalBridge` | `extract/webext.rs`, `geist`, `ext` | Permissions declared in `manifest.json` vs actual cross-world data flows (`MessageBusEdge`). |
| **Node.js RCE, Path Traversal, SSRF & FS/Env Theft** | `CWE-22`, `CWE-78`, `CWE-89`, `CWE-502`, `CWE-918` | `child_process` (`exec`, `execSync`, `spawn`), `fs.readFileSync` on `.ssh`/`.npmrc`/`.env`, `process.env` harvesting + outbound `http`/`https`/`net` | `geist`, `signal`, `rules`, `engine` | Build tools vs malicious `postinstall` / `preinstall` lifecycle scripts. |
| **Electron IPC & Preload RCE** | `CWE-94`, `CWE-284`, `CWE-693` | `nodeIntegration: true`, `contextIsolation: false`, `webSecurity: false`, `ipcMain`/`ipcRenderer` unsanitized `shell.openExternal` / `eval` bridges | `geist` (`electron_graph`), `rules` | Misconfigured `BrowserWindow` options + exposed preload bridges. |
| **Prototype Pollution & SSR State Leaks** | `CWE-1321`, `CWE-915`, `CWE-362` | Unchecked recursive merge/assign on `__proto__`, `constructor.prototype`, `Object.prototype[key] = val`, shared module-level SSR state | `rules`, `engine`, `deobfuscate` | `JSON.parse('{"__proto__": ...}')` folding must never emit `{ __proto__: ... }` object-literal proto mutation (`literals.rs` guard). |
| **Open Redirect, Origin & CSRF Bypasses** | `CWE-346`, `CWE-352`, `CWE-601`, `CWE-942` | `postMessage` missing `event.origin` validation, `location.href = tainted`, reflected CORS + credentials | `geist`, `rules` | Exact origin anchor checks vs prefix/substring bypasses. |
| **Cryptocurrency Drainers & Clipboard Hijackers** | `CWE-284`, `CWE-346` | `window.ethereum.request` (`eth_sendTransaction`, `personal_sign`, `eth_signTypedData_v4`), `navigator.clipboard.writeText` address swapping | `geist`, `signal`, `rules` | Legitimate Web3 wallet adapters vs obfuscated drainer modals. |
| **Hardcoded Secrets, Weak Crypto & Token Leakage** | `CWE-798`, `CWE-295`, `CWE-327`, `CWE-338` | High-entropy API keys, bearer tokens, private keys, hardcoded webhook URLs, `NODE_TLS_REJECT_UNAUTHORIZED=0`, weak PRNG/hashes | `findings`, `signal`, `rules` | Revealed only *after* string-array, Base64/RC4, or WASM linear-memory decryption. |

---

## Benchmark Dimensions

1. **Detection Recall, Precision & Per-CWE Metrics:** TP/FP/TN/FN, Precision, Recall, FPR, Youden's $J$, and MCC across benign, vulnerable, and CVE-pair suites (`bun run bench:geist`, `bun run bench:cve`, `bun run bench:verifier`).
2. **Vulnerability Detection Loss (VDL) Recovery:** Rule/finding recall on obfuscated vs unobfuscated pairs (measuring how much detection is recovered by `crates/deobfuscate` — `T10` track & SecBench/CVE evaluation).
3. **Sink Provenance Integrity:** 0% accidental removal of live host/exfiltration sinks during deobfuscation (`verify::host_sinks`).
