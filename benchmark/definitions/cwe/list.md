# Common Weakness Enumeration (CWE) Taxonomy & `ablework/core` Coverage

> Authoritative taxonomy mapping MITRE's **Common Weakness Enumeration (CWE)** to JavaScript/TypeScript/Web/Extension security analysis in `ablework/core` (`crates/geist`, `crates/rules`, `crates/signal`, `crates/deobfuscate`) and `benchmark/suites/`.

---

## 1. What Is CWE & How It Is Structured

The **Common Weakness Enumeration (CWE)** is MITRE's hierarchical dictionary (directed acyclic graph, ~900+ entries) of software and hardware **weakness types**—the underlying bug classes rather than specific product bugs (**CVEs**).

### Abstraction Levels (Broad → Specific)

| Level | Description | Role in `ablework/core` |
|---|---|---|
| **Pillar** | Highest-level root concept (e.g., *Improper Control of a Resource Through its Lifetime*) | Too broad for rule tags or benchmark tracks |
| **Class** | Language-independent weakness family (e.g., `CWE-74` Injection, `CWE-284` Access Control) | Useful for coarse reporting rollups |
| **Base** | Concrete, actionable weakness class (e.g., `CWE-79` XSS, `CWE-89` SQLi, `CWE-1321` Prototype Pollution) | **Primary level used by `crates/geist` & CVE mapping** (per MITRE guidance) |
| **Variant** | Narrow mechanism/tech-specific flaw (e.g., `CWE-80` Basic XSS, `CWE-81` Error-Message XSS) | Rolled up into Base CWEs unless rule-specific nuance helps triage |
| **Compound** | Multi-weakness relationships: **Chains** (sequential bugs, e.g., `CWE-22` → `CWE-798`) & **Composites** (simultaneous bugs) | Modeled via multi-step taint / cross-file / post-deobfuscation flows |

### Core MITRE Views
- **`CWE-1000` (Research Concepts):** Deep conceptual tree from Pillars → Variants; primary taxonomy reference for SAST engines.
- **`CWE-699` (Software Development):** Organized by engineering lifecycle concepts (auth, input validation, concurrency).
- **`CWE-1003` (Simplified Mapping):** Curated flat slice used for consistent CVE tagging.

---

## 2. Security Ecosystem Relationships

| Standard | Layer / Purpose | Example |
|---|---|---|
| **SARIF** | Scanner JSON interchange output (`analyzer geist --format sarif`) | Reports finding `ruleId`, trace path, and `CWE` tags |
| **CWE** | Conceptual code/design weakness class | `CWE-79` (Cross-Site Scripting) |
| **CVE** | Specific vulnerability instance in a product/package version | Tested pre- vs post-patch in [`suites/cve.ts`](../../suites/cve.ts) |
| **OWASP Top 10** | Executive risk buckets grouping related CWEs | `A03: Injection` (`CWE-79`, `CWE-89`, `CWE-78`, `CWE-94`, ...) |
| **CAPEC** | Common Attack Pattern Enumeration (how an adversary exploits a CWE) | `CAPEC-588` (DOM-Based XSS targeting `CWE-79`) |
| **MITRE ATT&CK** | Adversary Tactics, Techniques, and Procedures (TTPs) post-/pre-compromise | Execution, Credential Access, Exfiltration |
| **CISA KEV** | Known Exploited Vulnerabilities catalog | Weights annual MITRE/CISA CWE Top 25 rankings |

---

## 3. 2025 MITRE / CISA CWE Top 25 (JS/TS Relevance)

| Rank | CWE | Weakness Name | Applicability to JS / TS / Extensions |
|---:|---|---|---|
| 1 | `CWE-79` | Cross-Site Scripting (XSS) | **High** — DOM/React/SSR/extension UI (`geist` T01, T03, T09, T10; `cve`) |
| 2 | `CWE-89` | SQL Injection | **High** — Node/Bun SQL drivers (`geist` T04, T06, T09; `cve`) |
| 3 | `CWE-352` | Cross-Site Request Forgery (CSRF) | **High** — Express/session cookies/external extension messaging |
| 4 | `CWE-862` | Missing Authorization | **High** — API handlers, Electron IPC, WebExtension privileged bridges |
| 5 | `CWE-787` | Out-of-bounds Write | **Low (native only)** — C/C++/WASM/native Node addons |
| 6 | `CWE-22` | Path Traversal | **High** — Node/Bun `fs` & Client-Side Path Traversal (`geist` T03, T04, T06, T09; `cve`) |
| 7 | `CWE-416` | Use After Free | **Low (native only)** — JS engine / native addons |
| 8 | `CWE-125` | Out-of-bounds Read | **Low (native only)** — JS engine / native addons |
| 9 | `CWE-78` | OS Command Injection | **High** — `child_process`, Bun shell, Electron (`geist` T04, T06, T09, T10; `cve`) |
| 10 | `CWE-94` | Code Injection | **High** — `eval`, `Function`, `vm`, Electron preload (`geist` T04, T07; `cve`) |
| 11 | `CWE-120` | Classic Buffer Overflow | **Low (native only)** |
| 12 | `CWE-434` | Unrestricted Upload of Dangerous File | **High** — Node/Express/Bun upload handlers |
| 13 | `CWE-476` | NULL Pointer Dereference | **Low (native only)** |
| 14 | `CWE-121` | Stack-based Buffer Overflow | **Low (native only)** |
| 15 | `CWE-502` | Deserialization of Untrusted Data | **High** — `node-serialize`, `yaml.load`, unsafe IPC payloads |
| 16–25 | `CWE-20`, `CWE-306`, `CWE-918`, ... | Input Validation, Missing AuthN, SSRF, etc. | **High** for `CWE-918` (SSRF — `geist` T04, T06), `CWE-20`, `CWE-306` |

---

## 4. JS / TS / Extension CWE Coverage in `ablework/core`

### A. Actively Benchmarked in `geist` Tier-1 (`T01`–`T11`, 12 CWEs)
Tracked per-CWE in [`suites/geist.ts`](../../suites/geist.ts) and [`crates/geist/src/taxonomy.rs`](../../../crates/geist/src/taxonomy.rs):

| CWE | Name | `geist` Tracks | `cve.ts` Pairs | Typical JS / TS / Extension Manifestation | Status |
|---|---|---|---|---|---|
| `CWE-22` | Path Traversal / CSPT | T03, T04, T06, T09 | Yes | Unsanitized paths into `fs.*` / `Bun.file` without `path.resolve` containment check; Client-Side Path Traversal | `implemented` (100% T1) |
| `CWE-78` | OS Command Injection | T04, T06, T09, T10 | Yes | Tainted strings in `child_process.exec`/`spawn({shell:true})` or Bun `$` shell | `implemented` (100% T1) |
| `CWE-79` | Cross-Site Scripting (XSS) | T01, T03, T09, T10 | Yes | Tainted data reaching `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`, Trusted Types bypass, DOM clobbering | `implemented` (100% T1) |
| `CWE-89` | SQL Injection | T04, T06, T09 | Yes | Template-interpolated/concatenated SQL instead of parameterized queries (`mysql`/`pg`/`sqlite`) | `implemented` (100% T1) |
| `CWE-94` | Code Injection | T04, T07 | Yes | Tainted input into `eval`, `new Function`, `vm.runIn*`, `setTimeout(str)`, Electron `nodeIntegration`/`shell.openExternal` preload bridges | `implemented` (100% T1) |
| `CWE-284` | Improper Access Control | T08 | — | MV2/MV3 WebExtension external/content-to-background confused deputy (`chrome.runtime.onMessage` missing sender checks) | `implemented` (100% T1) |
| `CWE-346` | Origin Validation Error | T02, T10 | Yes | `window.addEventListener("message", ...)` missing or bypassable `event.origin` check (`.startsWith`, regex substring, missing origin anchor) | `implemented` (100% T1) |
| `CWE-362` | Race Condition / Shared State | T05 | Yes | Module-global mutable request/user state leaked across concurrent async SSR handlers | `implemented` (100% T1) |
| `CWE-601` | Open Redirect | T03, T10 | Yes | Unvalidated URL assigned to `location.href` / `location.replace` / `res.redirect` | `implemented` (100% T1) |
| `CWE-918` | Server-Side Request Forgery (SSRF) | T04, T06 | — | Server-side `fetch(userUrl)` / `http.request` targeting internal metadata (`169.254.169.254`) or localhost | `implemented` (100% T1) |
| `CWE-922` | Insecure Storage of Sensitive Info | T11 | — | Storing JWTs, session tokens, passwords, or API keys in unencrypted `localStorage`/`sessionStorage` | `implemented` (100% T1) |
| `CWE-1321` | Prototype Pollution | T05 | Yes | Recursive object merge/clone writing `__proto__`, `constructor`, or `prototype` | `implemented` (100% T1) |

### B. Mapped in `crates/geist` Taxonomy / Packs (No Dedicated Tier-1 Track Yet)
Present in [`crates/geist/src/taxonomy.rs`](../../../crates/geist/src/taxonomy.rs) or [`crates/geist/src/pack/`](../../../crates/geist/src/pack):

| CWE | Name | Typical JS / TS / Extension Pattern | Status |
|---|---|---|---|
| `CWE-200` | Exposure of Sensitive Information | Exposing secrets, PII, `process.env`, stack traces, or SSR props to client/logs | `mapped` (needs Tier-1 track) |
| `CWE-276` | Incorrect Default Permissions | Over-permissive extension `manifest.json` (`<all_urls>`, `activeTab` + broad hosts, Electron defaults) | `mapped` (needs Tier-1 track) |
| `CWE-295` | Improper Certificate Validation | `NODE_TLS_REJECT_UNAUTHORIZED = "0"`, `rejectUnauthorized: false` | `mapped` (needs Tier-1 track) |
| `CWE-327` | Use of Broken/Risky Crypto | MD5/SHA-1 password hashing, ECB mode, static keys/IVs, `crypto.createCipher` | `mapped` (needs Tier-1 track) |
| `CWE-693` | Protection Mechanism Failure | Disabled CSP / CORS / security headers, DNR CSP stripping in extensions | `mapped` (needs Tier-1 track) |
| `CWE-798` | Use of Hard-coded Credentials | API keys/tokens/webhook secrets bundled in SPAs, `NEXT_PUBLIC_*`, or extensions | `mapped` (needs Tier-1 track) |

### C. Planned JS / TS Expansion Candidates

| Category | CWE | Weakness | Typical JS / TS Manifestation |
|---|---|---|---|
| **Injection & Parsing** | `CWE-113` | HTTP Header / CRLF Injection | Tainted input passed to `res.setHeader` / `writeHead` |
| | `CWE-502` | Unsafe Deserialization | `node-serialize`, `serialize-javascript`, `js-yaml` `yaml.load` |
| | `CWE-611` | XML External Entity (XXE) | `libxmljs` / XML parsers with DTD / external entity resolution enabled |
| | `CWE-943` | NoSQL Injection | Raw request objects (`{$ne: null}`, `{$where: ...}`) passed to MongoDB/ODM queries |
| | `CWE-1336` | Server-Side Template Injection (SSTI) | User strings compiled directly via `ejs`/`pug`/`handlebars`/`nunjucks` |
| **JS Runtime & Logic** | `CWE-915` | Mass Assignment | `Object.assign(user, req.body)` overwriting protected fields (`isAdmin`, `role`) |
| | `CWE-1333` | ReDoS (Inefficient Regex Complexity) | Catastrophic backtracking regexes `(a+)+$` blocking the Node/Bun/Browser event loop |
| | `CWE-434` | Unrestricted File Upload | Accepting uploads without extension/MIME/path validation |
| **Auth, Cookies & Web** | `CWE-306` | Missing Authentication | Unauthenticated admin/sensitive API endpoints or IPC commands |
| | `CWE-352` | Cross-Site Request Forgery (CSRF) | Cookie-auth state mutations missing CSRF token or `SameSite` policy |
| | `CWE-862` / `CWE-863` | Missing / Incorrect Authorization | Missing role/ownership checks on Express/Next.js routes or `onMessageExternal` |
| | `CWE-942` | Overly Permissive CORS | Reflected `Origin` or `*` paired with `Access-Control-Allow-Credentials: true` |
| | `CWE-614` / `CWE-1004` | Missing `Secure` / `HttpOnly` Flags | Session cookies accessible via `document.cookie` or sent over plaintext HTTP |
| **Crypto & Telemetry** | `CWE-330` / `CWE-338` | Weak PRNG (`Math.random`) | Using `Math.random()` for tokens, nonces, or session identifiers |
| | `CWE-312` | Cleartext Storage of Sensitive Info | Logging or storing plaintext credentials/tokens |
| | `CWE-117` | Improper Log Output Neutralization | Newline/control-char log forging via unescaped request input |

---

## 5. Benchmark Evaluation Mechanics

- **Tier-1 Track & Per-CWE (`bun run bench:geist`):** Runs 142 cases across `T01`–`T10`, computing per-track and per-CWE **TP, FP, TN, FN, Precision, Recall, F1, FPR, Youden's $J = \text{TPR} - \text{FPR}$, and MCC**.
- **Tier-2 Dual-State CVE (`bun run bench:cve`):** Evaluates pre-patch vs post-patch CVE pairs (`Pre-Patch Recall` vs `Post-Patch Clearance / FPR`).
- **VDL & Deobfuscation Pairing (`T10`):** Verifies that obfuscating a vulnerable flow does not evade `geist` once `deobfuscate` recovers it (**0% Vulnerability Detection Loss**).
- **Sink Preservation (`verify::host_sinks`):** Ensures deobfuscation never silently drops security sinks required for downstream CWE detection.
