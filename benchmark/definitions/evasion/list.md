# Adversarial Malware & Security-Scanner Evasion Techniques

## What Are Evasion Techniques?

**Evasion techniques** are deliberate tricks designed to bypass static security analyzers, signature scanners, human code review, and browser security policies (CSP) while delivering malicious behavior at runtime. Unlike generic minification or standard obfuscation, evasion focuses on *hiding intent from detection rules*: invisible Unicode steganography, trojanized library appends, disguised API lookups, and dynamic multi-stage payload decryption.

### Why Evasion Matters for `ablework/core`

- `crates/deobfuscate` feeds clean, normalized JavaScript into `crates/geist`, `crates/signal`, and `crates/rules`.
- If a scanner sees raw stego characters, aliased `chrome` handles, `Reflect.get(window, ...)`, or AES-encrypted buffers, static rules miss the payload completely (high Vulnerability Detection Loss / false negatives).
- Conversely, benign emoji/i18n strings or standard vendor libraries must never trigger false positives.

---

## Evasion Vector List

### 1. Unicode & Invisible Steganography

| Technique | Mechanism & Codepoint Range | Real-World Vector | `ablework/core` Handler |
|---|---|---|---|
| **Variation Selector Steganography** | Binary/byte payloads encoded in `U+FE00..U+FE0F` and `U+E0100..U+E01EF` inside seemingly benign strings or comments, decoded via `for..of` codepoint iteration | **GlassWorm** (VS Code/OpenVSX worm) | `passes/unicode_stego.rs` + `eval::Machine` `Buffer.from` / `for..of` |
| **Unicode Tags, PUA & ZWSP/Hangul Runs** | Invisible `U+E0000..E007F` Tags, Private Use Area, zero-width spaces (`U+200B..200F`), Hangul fillers encoding hidden eval strings | Hidden droppers & paste payloads | `passes/unicode_stego.rs` |
| **BiDi & UTS #39 Confusables** | Right-to-left overrides (`U+202E` etc.) and Cyrillic/Greek homoglyph identifiers masquerading as ASCII APIs | Trojan Source & visual spoofing | `passes/unicode_names.rs` (preserves legitimate emoji selectors) |

### 2. Asset, Supply-Chain & Extension Evasion

| Technique | Mechanism | Real-World Vector | `ablework/core` Handler |
|---|---|---|---|
| **Non-JS Asset Payloads** | C2 payloads hidden in PNG trailing bytes, JPEG/EXIF metadata, `_locales/*.json` messages, or standalone `.wasm` | **GhostPoster** campaign | `extract/webext.rs` VFS asset scanner |
| **Trojanized Vendor Splices** | Small obfuscated skimmer/exfil IIFE appended to or spliced into a large legitimate library (jQuery, Lodash, Analytics) to evade entropy/size heuristics | **Magecart / E-commerce Skimmers** | `analysis/vendor_splice.rs` statement-level outlier scoring |
| **DNR Header / CSP Stripping** | Removing `Content-Security-Policy`, `X-Frame-Options`, or modifying CORS headers via static/dynamic MV3 `declarativeNetRequest` rules | Malicious MV3 extensions (**ShadyPanda / RedDirection / Rilide**) | `extract/webext.rs` `DnrHeaderAudit` |
| **Offscreen / UserScripts / Sandbox Bridges** | Splitting DOM/network privilege across `Offscreen`, `UserScripts`, or `Sandbox` HTML pages communicating over `window.postMessage` → `eval` | MV3 CSP bypass & silent background exfil | `extract/webext.rs` `ExecutionWorld` + `SandboxEvalBridgeEdge` |
| **Alias-Aware API Masking** | `const c = globalThis["ch" + "rome"]; Reflect.get(c, "cookies").getAll(...)` | Extension permission evasion | `extract/webext.rs` alias-aware tracking + `eval::Machine` `Reflect.*` |

### 3. Dynamic, Cryptographic & Sandbox-Aware Staging

| Technique | Mechanism | Real-World Vector | `ablework/core` Handler |
|---|---|---|---|
| **Encrypted `crypto.subtle` Staging** | Embedded ciphertext decrypted at runtime via `crypto.subtle.decrypt({ name: "AES-GCM" \| "AES-CBC", ... })` with constant keys/IVs or `SHA-256` key derivation | Multi-stage encrypted loaders | `eval::crypto` (`ring` SHA-256, AES-128/256-GCM, FIPS-197 AES-CBC) |
| **Dynamic `import("data:...")` & Async Constructors** | `AsyncFunction(...)()`, `GeneratorFunction(...)()`, `import("data:text/javascript;base64,...")` | Modern ESM/worker payload execution | `eval::Machine` + `extract/data_uri.rs` |
| **Runtime-Keyed / Environment-Gated Loaders** | Decryption keyed on `navigator`/`location`/`document` probes or multi-pass runtime hash loops | Targeted & anti-analysis payloads | Opt-in `--features sandbox-boa` + `--allow-sandbox` (recording `Proxy` stubs & `eval` hooks) |
| **Anti-Debug & Sandbox Fingerprinting** | `debugger` timing deltas, `outerWidth - innerWidth`, `console` getter inspection, `Error.prepareStackTrace`, `fn.toString()` regex checks | Malware & anti-bot evasion | `passes/antidebug.rs` + `FixedClock` / deterministic `performance.now()` in `sandbox` |

---

## Benchmark Dimensions (Planned for Evasion)

1. **Detection Recovery:** Recall on evasive malware/extension samples that evade naive static scanning before deobfuscation.
2. **False-Positive Resistance (FPR):** Clean 0% false positives on benign minified apps, emoji-heavy UI bundles, and unmodified vendor libraries.
3. **Cross-Layer Unpacking:** End-to-end recovery of hidden payloads from stego, DNR, `crypto.subtle`, and `SandboxEvalBridge` fixtures.
