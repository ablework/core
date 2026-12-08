# Proposed `crates/*` Expansion Roadmap (`ablework/core`)

> Status: **Research & Architecture Blueprints** (none of these crates are added to workspace `Cargo.toml` yet; each lives as a standalone `crates/<name>/DESIGN.md` for discussion).
> Date: `2026-12-08`

This document maps **11 proposed pure-Rust crates** (plus the companion **Effect-TS Agent Orchestrator** in [`docs/AGENT_EFFECT_DESIGN.md`](AGENT_EFFECT_DESIGN.md)) synthesized from `super/ARTEX` subsystems and battle-tested open-source GitHub security tools, designed to plug directly into `ablework/core`'s existing foundation (`Vault`, `GraphStore`, `schema`, `syntax`, `deobfuscate`, `signal`, `geist`, `domain`, `services`, `worker`) under strict **`MIT OR Apache-2.0`** license hygiene and **static-by-default / opt-in-active** guardrails.

---

## 1. End-to-End Platform Dataflow

```text
  [1. External Recon & Capture]
     domain (Subdomains/DNS/TLS/RDAP/Web) ──┐
     traffic (MITM Proxy / WS / SSE / HAR) ─┼──► Vault (immutable versioned sandboxes)
     unpack (.js.map / .git / .asar / APK) ─┘       │
                                                    ▼
  [2. Pure-Static Recovery & Deep Analysis]   worker -> deobfuscate + syntax + signal
                                                    │
         ┌──────────────────┬───────────────────────┼───────────────────────┐
         ▼                  ▼                       ▼                       ▼
      pathway            secret                  posture                  geist
  (URLs/APIs/RPCs,   (AST secrets,           (CSP, CORS, cookies,    (JS/TS taint,
   params, schemas,   offline AKIA/JWT/       headers, JWT/OAuth,     DOM XSS, origin
   chunk manifests,   SAS blast radius)       takeover, WAF)          bypasses)
   role guards)             │                       │                       │
         └──────────────────┴───────────────────────┴───────────────────────┘
                                                    │
                                                    ▼
                                       GraphStore (open property graph)
                                                    │
                                                    ├──► atlas (offline/adaptive OSV/CPE/KEV/EPSS advisory DB)
  [3. Opt-In Governed Active Testing]               ├──► cloud (S3/GCS/Azure/Firebase/Supabase/Algolia)
     (Scope + EgressGovernor + BotCheckpoint)       └──► probe (YAML templates, soft-404 fuzzer,
                                                            x8 param miner, Clairvoyance GraphQL,
                                                            BOLA/403 auth-matrix diff)
                                                              ▲
                                                              │ (Blind SSRF/XXE/XSS callbacks)
                                                           canary (Self-hosted DNS/HTTP/SMTP OOB)
                                                              │
  [4. Tamper-Evident Reporting]                               ▼
                                                           dossier (SHA-256 pinned evidence,
                                                            PoE + counterevidence, offline CWE/WSTG/
                                                            ATT&CK + CVSS, SARIF/Markdown/Bundle)
```

---

## 2. Master Crate Matrix

| Proposed Crate | Design Doc | Layer | ARTEX / Open-Source Inspiration | Default Mode | Opt-In Active Tier |
|---|---|---|---|---|---|
| **`crates/pathway`** | [`crates/pathway/DESIGN.md`](../crates/pathway/DESIGN.md) | Layer 2 | `jsluice`, `katana`, `gau`, `LinkFinder`, OpenAPI/GraphQL/WSDL/HTMX/tRPC/PHP/CGI | **100% Static** (JS AST, HTML/Forms, Specs, HAR, chunk maps, role guards, response inference) | Passive archives (Wayback/URLScan) + governed spider (`Scope` + `EgressGovernor`) |
| **`crates/unpack`** | [`crates/unpack/DESIGN.md`](../crates/unpack/DESIGN.md) | Layer 2 | `sourcemapper`, `git-dumper`, `GitTools`, `asar`, `apiaxess`, `Retire.js` | **100% Static** (`.js.map`, `.asar`, APK/IPA, `.DS_Store`, client SBOM) | Remote `.map` & pure-Rust `/.git/` fetch into `Vault` (zero `git` CLI!) |
| **`crates/secret`** | [`crates/secret/DESIGN.md`](../crates/secret/DESIGN.md) | Layer 2 | `mongodb/kingfisher` (Rust), `noseyparker` (Rust), `trufflehog`, `gitleaks`, `jsluice` | **100% Static** (Oxc AST context + offline AKIA/JWT/SAS/PEM blast radius) | Read-only live provider `whoami` verification (`VerificationMode::AllowlistedProviders`) |
| **`crates/posture`** | [`crates/posture/DESIGN.md`](../crates/posture/DESIGN.md) | Layer 2 | `google/csp-evaluator`, `Corsy`, `jwt_tool`, `subzy`, `wafw00f`, `http-observatory` | **100% Static** (CSP3 bypasses, cookies, headers, JWT/OIDC, CNAME takeover matching) | Surgical 5-origin CORS probes, nonce reuse check, takeover body confirm |
| **`crates/atlas`** | [`crates/atlas/DESIGN.md`](../crates/atlas/DESIGN.md) | Layer 2 | `trivy-db`, `grype-db`, `osv-scanner`, `Retire.js`, CISA KEV, FIRST EPSS | **100% Offline SQLite** (`WebCore` JS/web/CMS -> multi-ecosystem SemVer/CPE + KEV/EPSS) | Profiled / adaptive ecosystem bulk zip sync (`osv.dev` + KEV + EPSS) + opt-in thin API cache |
| **`crates/traffic`** | [`crates/traffic/DESIGN.md`](../crates/traffic/DESIGN.md) | Layer 2 / 4 | `super/ARTEX/traffic` (`rewrite/`, `replay.go`, `stream.go`, `har.go`), `Caido`, `mitmproxy` | **Offline HAR** + SQLite/blob exchange store + rewrite/diff engine | Embedded pure-Rust HTTP/HTTPS/SOCKS5/WS/SSE recording proxy (`Scope`-gated MITM) |
| **`crates/cloud`** | [`crates/cloud/DESIGN.md`](../crates/cloud/DESIGN.md) | Layer 2 | `cloud_enum`, `S3Scanner`, `openfirebase`, Supabase/Algolia recon | **100% Static** (extract cloud/BaaS assets from JS, DNS, CSP, `pathway`, `secret`) | Read-only exposure checks (`HEAD`, `shallow=true`, `max-keys=10`, `Prefer: count=exact`) |
| **`crates/probe`** | [`crates/probe/DESIGN.md`](../crates/probe/DESIGN.md) | Layer 3 | `nuclei`, `feroxbuster` (Rust), `x8` (Rust), `kiterunner`, `clairvoyance`, `nomore403`, `Autorize`, `param-miner` | **Off by default** (requires `ReconMode::Full` + `Scope` + `max_requests`) | YAML templates, soft-404 API/path fuzzer, binary-search param miner, GraphQL recovery, BOLA/403 auth-diff |
| **`crates/canary`** | [`crates/canary/DESIGN.md`](../crates/canary/DESIGN.md) | Layer 4 | `projectdiscovery/interactsh`, Burp Collaborator, `rbndr` | **Library / Token Generator** | Self-hosted pure-Rust DNS/HTTP/SMTP OOB listener + gRPC `CanaryService` hit stream |
| **`crates/dossier`** | [`crates/dossier/DESIGN.md`](../crates/dossier/DESIGN.md) | Layer 3 / 4 | `super/ARTEX/{evidence,knowledge,report}`, SARIF 2.1.0, CVSS 3.1/4.0 | **100% Static** (zero network!) | None (pure verification, taxonomy, dedup & reporting) |
| **`crates/mission`** | [`crates/mission/DESIGN.md`](../crates/mission/DESIGN.md) | Layer 4 | `super/ARTEX/{guard,intercept,agent/{hypothesis,coverage_ledger,coldgraph,failloop,gate_constant,untrusted_boundary}}` | **100% Deterministic State & Policy** (Exploration Graph, PreToolUse gate, loop breakers, nonce framing, AES-GCM keyring) | gRPC `MissionService` + optional MCP gateway driven by the **Effect-TS Agent Orchestrator** ([`docs/AGENT_EFFECT_DESIGN.md`](AGENT_EFFECT_DESIGN.md)) |

---

## 3. Recommended Build Order

### Wave 1 — Maximum Static Leverage (Zero Extra Network Risk)
These plug straight into `Vault` + `deobfuscate` + `worker` + `GraphStore` right now:
1. **`crates/unpack`** (Source Maps + client SBOM + `.asar`/APK) — recovers original unminified TypeScript/JSX trees into `Vault`, multiplying the accuracy of every downstream crate.
2. **`crates/pathway`** (Tier 1–3 static first: JS/TS AST, HTML/Forms, OpenAPI/GraphQL/robots/sitemap, chunk maps, role guards) — turns raw JS/HTML blobs into typed API contracts in `GraphStore`.
3. **`crates/secret`** (static AST scanner + offline AKIA/JWT/SAS/PEM decoder) — high-signal findings over deobfuscated bundles & recovered source maps.
4. **`crates/posture`** (static CSP3 evaluator, CORS/cookie/header/JWT/OIDC auditor, CNAME takeover matcher) — instant zero-noise findings on data `domain` already collects.

### Wave 2 — Session Capture, Advisories, Evidence & Honest Reporting
5. **`crates/atlas`** — offline & adaptive SQLite advisory catalog (`WebCore` `npm`/`Packagist`/web-server CPEs + CISA KEV + EPSS, scaling cleanly to multi-ecosystem OSV feeds).
6. **`crates/traffic`** — captures real authenticated browser/Playwright/mobile sessions (+ offline HAR import), feeding real runtime payloads into `pathway`, `secret`, and `posture`, plus Replay + Diff.
7. **`crates/dossier`** — brings ARTEX's strongest quality discipline (`PoE`, `counterevidence`, `report_stale()`, SHA-256 pinned evidence, offline CWE/WSTG/ATT&CK taxonomy, SARIF & Markdown exports) across all crates.

### Wave 3 — Governed Active Security Testing & Cloud
8. **`crates/cloud`** — evidence-linked read-only auditing for S3/GCS/Azure/R2, Firebase, Supabase, and Algolia.
9. **`crates/canary`** — self-hosted OOB DNS/HTTP/SMTP hit collector for blind vulnerability verification.
10. **`crates/probe`** — Nuclei-style YAML template runner, adaptive soft-404 path/API fuzzer, `x8`-style parameter miner, Clairvoyance GraphQL recovery, and BOLA/403 auth-matrix diff engine.

### Wave 4 — Agent-in-the-Loop Governance & Effect-TS Orchestration
11. **`crates/mission`** — Rust Exploration Graph (goals, intents, closed hypotheses, negative coverage ledger, cold-graph compaction), typed `PreToolUse` approval/policy gate, fail/sweep loop breakers, nonce framing, AES-256-GCM keyring, and gRPC/MCP gateway.
12. **Effect-TS Agent Orchestrator ([`docs/AGENT_EFFECT_DESIGN.md`](AGENT_EFFECT_DESIGN.md))** — TypeScript + Bun + Effect (`@effect/ai`, Fibers, `Queue` `steerBox`, `Deferred` approvals, `SubscriptionRef` `/btw` side questions, `LlmPool` failover/rotation) driving `ablework/core` over strongly-typed gRPC.

---

## 4. Shared Cross-Cutting Guardrails

Every proposed crate follows `GOAL.md` and `AGENTS.md`:
- **Pure Rust, `MIT OR Apache-2.0` transitive dependencies only** (no GPL/AGPL/LGPL/MPL-only crates, no OpenSSL/C++ Hyperscan, no shelling out to `git`/Node/Python/Go).
- **100% static default**: active probes, live credential verification, cloud checks, proxy listening, and OOB listeners stay strictly gated behind explicit runtime modes (`ReconMode::Full`, `Scope`, `CloudScope`, `VerificationMode`) and/or Cargo feature flags.
- **No silent noise or data loss**: every active network call runs through `domain::Scope` + `EgressGovernor` (`NoiseProfile`) + `detect_bot_checkpoint` circuit-breaking + deterministic request budgets.
- **Domain-agnostic storage**: all entity/relation slugs live in `crates/schema`, raw artifacts live in `crates/vault`, queryable topology lives in `crates/graph`, and every service exposes pure-Rust gRPC via `crates/proto` + `crates/services`.
