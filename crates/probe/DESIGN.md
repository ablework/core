# `crates/probe` — Scope-Governed Template Scanner, Context-Aware Fuzzer & Auth-Diff Engine (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/probe` is the unified **opt-in active testing engine** for `ablework/core`. Instead of fuzzing blind wordlists with zero context, it consumes the canonical contracts produced by `crates/pathway` and the infrastructure discovered by `crates/domain`, while enforcing `domain::Scope`, `EgressGovernor` (`NoiseProfile`), `detect_bot_checkpoint` circuit-breaking, and optional `crates/traffic` recording + `crates/canary` OOB correlation on every single request.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/probe` improves on it in pure Rust |
|---|---|---|
| `projectdiscovery/nuclei` | Declarative YAML vulnerability templates (HTTP/DNS/TLS requests, multi-step extractors, status/word/regex/DSL matchers) | Pure-Rust, zero-Go template engine executing Nuclei-style YAML packs (hot-loadable under `packs/templates/`), automatically scoped by `domain::Scope` and auto-selected based on `signal` / `domain` tech fingerprints in `GraphStore`! |
| `epi052/feroxbuster` (Rust) + `ffuf/ffuf` | Blazing-fast async recursive path/content discovery + smart wildcard/soft-404 calibration | Adaptive soft-404 baseline calibrator (status + byte length + word/line count + SimHash body distance) built directly on `tokio` + `EgressGovernor` + `BotCheckpoint` auto-pause. |
| `assetnote/kiterunner` | Context-aware REST API route & verb discovery (testing `GET`/`POST`/`PUT`/`DELETE`/`PATCH` + `Content-Type: application/json` instead of static `.html` wordlists) | Seeds discovery from `pathway` API prefixes (`/api/v2/...`) and naming patterns observed in the target's own JS bundles. |
| `Sh1Yo/x8` (Rust) + `s0md3v/Arjun` + `PortSwigger/param-miner` | High-speed hidden parameter & unkeyed-header discovery via binary-search chunking | Packs `N` candidate query/JSON/form params or headers (`X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`) per request, detects reflection/status/length/cache-header deltas, and binary-searches down to the exact active parameter in $O(\log N)$ requests! |
| `nikitastupin/clairvoyance` + `graphql-cop` | GraphQL schema recovery when `__schema` introspection is disabled (harvesting `"Did you mean ...?"` suggestion errors) + batching/alias/depth/field-suggestion checks | Feeds recovered GraphQL operations straight back into `crates/pathway` contracts and `GraphStore`. |
| `cipher387/nomore403` + Burp `Autorize` | 403/401 access-control bypass testing & multi-identity BOLA/BFLA authorization matrix testing | Takes `pathway` endpoints (especially those tagged with `guard_hints` like `user.role === 'admin'`) and replays each under `Admin` vs `User` vs `Unauthenticated` session profiles, flagging structural response similarity via `traffic`'s diff engine! |
| `Hackmanit/Web-Cache-Vulnerability-Scanner` + `defparam/smuggler` | Unkeyed header cache poisoning probes + surgical HTTP/1.1 CL.TE/TE.CL timing checks (strictly opt-in) | Always uses cache-buster query params (`?cb=<rand>`) so tests never poison real users' caches. |

---

## 2. Architecture & Modules

```text
Inputs: Pathway contracts + GraphStore tech tags + Session profiles + YAML Template packs
   │
   ▼
crates/probe
   ├── safety.rs      — Mandatory Scope + SSRF + EgressGovernor + BotCheckpoint circuit-breaker
   │                    + request budget cap (`max_requests` hard ceiling per job!)
   ├── template.rs    — Declarative YAML template runner (HTTP/DNS/TLS, extractors, matchers, DSL)
   ├── calibrate.rs   — Soft-404 & dynamic-noise baseline fingerprinting (status, size, SimHash)
   ├── discover.rs    — Recursive path + context-aware API route/verb fuzzer (Feroxbuster + Kiterunner)
   ├── param_mine.rs  — Binary-search hidden query/JSON/form/header parameter miner (x8 + Param Miner)
   ├── graphql.rs     — Introspection, Clairvoyance suggestion recovery, batching/alias/depth audit
   ├── auth_diff.rs   — Multi-session BOLA/BFLA matrix + 403/401 bypass differential tester
   └── cache.rs       — Safe cache-busted unkeyed header/param poisoning detector
   │
   ▼
Outputs: findings::Finding + traffic exchange IDs + newly discovered Pathways -> GraphStore & dossier
```

### Hard Safety & Anti-Abuse Invariants
1. **Opt-In Active Only**: Zero probes ever run under `ReconMode::PassiveOnly` or `ReconMode::DnsOnly`. Every engine call requires `ReconMode::Full`, a non-empty `domain::Scope`, and an explicit `max_requests` budget cap.
2. **Automatic `BotCheckpoint` Circuit Breaker**: If a host triggers consecutive WAF/CAPTCHA blocks (`detect_bot_checkpoint`), `probe` pauses or aborts probing that host cleanly instead of hammering a blocked target.
3. **Cache-Buster Enforcement**: Any header/cache-poisoning probe MUST inject a random cache-buster parameter or custom vary header so production CDN caches are never polluted for third-party users.
4. **Tech-Gated Template Selection**: Templates declare `tags: ["wordpress", "spring", "nextjs", "graphql"]` and `probe` selects only templates matching the target's `GraphStore` `tech` entities by default (dramatically reducing noise).

---

## 3. gRPC Surface (`ProbeService`)

- `RunTemplates` (server-streaming `ProbeEvent`: matched findings + warnings + budget counters)
- `DiscoverPaths` (adaptive path/API route discovery)
- `MineParameters` (hidden GET/POST/JSON/header discovery on one or more `Pathway`s)
- `AuditGraphql` (introspection + Clairvoyance blind recovery + misconfig checks)
- `RunAuthMatrix` (multi-identity BOLA/BFLA & 403-bypass differential sweep over `Pathway`s)

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `domain` (`Scope`, `EgressGovernor`, `WebFetcher`, `detect_bot_checkpoint`), `pathway`, `traffic` (diff engine & optional recording), `canary` (optional OOB correlation), `findings`, `graph`, `schema`
- `serde_yaml` / `yaml-rust2`, `regex`, `tokio`, `reqwest`, `ring`
- Zero GPL/MPL dependencies.

---

## 5. Open Questions for Discussion

1. Should `crates/probe` stay **100% pure Rust** and run a clean, safe subset of Nuclei YAML templates (HTTP + DNS + TLS + extractors/matchers/DSL), avoiding arbitrary `code:`/`headless:` template execution to preserve `GOAL.md`'s safety invariants? *(Strongly recommended: yes!)*
2. Should `probe` route all outbound HTTP requests through `crates/traffic` when a capture session is active so every confirmed finding automatically links to its raw request/response evidence?
3. Should dangerous/disruptive checks (HTTP request smuggling, state-changing `POST`/`DELETE` auth-matrix replays) require a second explicit flag (`allow_state_changing: true` / `allow_intrusive: true`) beyond `ReconMode::Full`?
