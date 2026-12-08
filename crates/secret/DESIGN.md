# `crates/secret` — AST-Aware Secret Scanner, Offline Blast-Radius Classifier & Opt-In Verifier (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/secret` detects hardcoded credentials, API tokens, private keys, cloud configs, and session material across everything stored in `Vault` (deobfuscated JS/TS, reconstructed source maps, HTML, browser extensions, Electron/mobile bundles, and captured HTTP traffic), classifies their **offline blast radius** without touching the network, and optionally verifies live credentials behind explicit opt-in gates.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/secret` improves on it in pure Rust |
|---|---|---|
| `mongodb/kingfisher` (Rust) | Fast prefiltered pattern matching, AST context, **live credential validation & permission/blast-radius mapping** | Uses `crates/syntax` (Oxc AST) directly on **deobfuscated** JS/TS + `Vault` snapshots (zero Hyperscan C++ dependency; pure-Rust `aho-corasick` + `regex-automata`). |
| `praetorian-inc/noseyparker` (Rust) | High-throughput scanning with structural context scoring & deduplication across history | Scans across immutable `Vault` snapshots & recovered `.git` commits (`crates/unpack`) to catch secrets introduced and later removed. |
| `trufflesecurity/trufflehog` | Broad provider detector library + active verification concept | Strict **100% static default** (`verify` off by default, requires explicit `allow_live_verify` + provider allowlist + audit trail). |
| `gitleaks/gitleaks` | Clean declarative TOML/YAML detector rules with entropy & allowlist stopwords | Embeds curated built-in detectors + supports hot-loadable custom detector packs (mirroring `packs/` for `geist`). |
| `BishopFox/jsluice` | Extracting secrets alongside JS AST assignments & object literals | Tracks variable/property/call-site names (`stripe.setApiKey(k)`, `Authorization: \`Bearer \${tok}\``, `firebaseConfig = {...}`) so generic high-entropy strings are only flagged when bound to credential sinks/keys. |

---

## 2. Detection & Triage Pipeline (3 Stages)

### Stage 1 — Fast Prefilter + Structural & AST Extraction (100% Static)
1. **Aho-Corasick literal prefilter**: quickly skips files/lines with no provider prefixes (`AKIA`, `ASIA`, `ghp_`, `github_pat_`, `sk_live_`, `sk-proj-`, `AIza`, `xoxb-`, `SG.`, `eyJ`, `-----BEGIN`, `DefaultEndpointsProtocol=`, etc.).
2. **Oxc AST Context Pass (for JS/TS/JSX/TSX)**:
   - Resolves string concatenations and object literals (`{ apiKey: "...", authDomain: "...", databaseURL: "..." }` -> grouped **Firebase / AWS / Stripe / Supabase credential bundle** rather than 4 disjoint hits!).
   - Captures lexical binding context (`varName`, `propKey`, `callee`, enclosing function/file) to assign a **Context Confidence Score** and suppress false positives (CSS hashes, base64 inline SVGs/fonts, webpack chunk hashes, test/example/placeholder tokens like `sk_test_...`, `EXAMPLE`, `xxxx`).
3. **Structured Text / Config / Traffic Pass**:
   - JSON/YAML/`.env`/HTML/HTTP headers (`Authorization`, `Cookie`, `X-API-Key`, URL userinfo `https://user:pass@host`, Basic Auth base64 decoding).

### Stage 2 — Offline Decoding & Blast-Radius Enrichment (100% Static, Zero Network)
Before making a single outbound request, extract maximum intelligence offline:
- **AWS Access Key IDs (`AKIA*` / `ASIA*`)**: Decode the base32 middle bytes to recover the **12-digit AWS Account ID** completely offline!
- **JWTs (`eyJ...`)**: Decode header + claims (`iss`, `sub`, `aud`, `role`, `scope`, `exp`, `iat`), flag whether expired vs. still valid, detect `alg: none` or privileged claims (`admin: true`).
- **Azure SAS Tokens / Connection Strings**: Parse signed permissions (`sp=rwdlac`), expiry (`se=`), target storage account & container offline.
- **Private Keys (PEM / JWK / SSH)**: Parse key type (RSA/ECDSA/Ed25519), bit size, encrypted vs. unencrypted, and compute SPKI SHA-256 fingerprint (linking to TLS certs in `GraphStore`!).
- **Google/Firebase/Supabase/Stripe/GitHub Tokens**: Classify environment (`live` vs `test` vs `publishable` vs `secret`), and cross-link `projectId` / `supabaseUrl` directly to `crates/cloud`!

### Stage 3 — Opt-In Active Verification (Strictly Gated)
- Disabled by default (`VerificationMode::Off`).
- When explicitly enabled by an operator (`VerificationMode::AllowlistedProviders` + Cargo feature or runtime policy):
  - Executes read-only, non-destructive `whoami` checks (e.g., AWS `sts:GetCallerIdentity`, GitHub `/user`, Stripe `/v1/balance`, Slack `auth.test`, OpenAI `/v1/models`) routed through `EgressGovernor` (never mutates/revokes anything).
  - Records verification status (`Live`, `Revoked`, `Expired`, `Unverified`, `RateLimited`) + discovered identity/scopes.

---

## 3. Data Model, Redaction & Storage

- **Redaction by default in Graph & Logs**: Never emit raw plaintext secrets into `tracing` logs or `GraphStore` properties!
  - Store SHA-256 fingerprint (`secret:sha256:<digest>`), masked preview (`sk_live_51N...8f2A`), provider, key class, offline decoded metadata, and `vault://<sandbox>@<snap>/<path>#L<line>` provenance.
  - Full unredacted match (if requested) stays strictly inside the target's `Vault` report (`reports/.../secrets.json`).
- **Graph edges (`schema`)**:
  - `finding` / `secret` `--found_in-->` `artifact:sha256:<digest>`
  - `secret` `--grants_access_to-->` `cloud_bucket` / `endpoint` / `domain` (e.g., linking an AWS Account ID, Firebase project, or JWT `iss` directly to existing graph entities!).

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `aho-corasick`, `regex`, `base64`, `ring` (SHA-256 / HMAC), `syntax` (Oxc AST), `vault`, `graph`, `schema`, `findings`
- Optional feature `live-verify` -> `reqwest` + `domain::EgressGovernor`.

---

## 5. Open Questions for Discussion

1. Should `crates/secret` replace/supersede the simple secret regex rules currently in `crates/rules`, or feed into `crates/engine` and `crates/worker` as a unified detector crate?
2. Should `secret` be a first-class entity kind in `crates/schema` (`kinds::SECRET = "secret"`), or always represented as a `kinds::FINDING` with `category = "secret"`?
3. How should multi-part credentials (e.g., `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`, or `client_id` + `client_secret`) be paired across nearby lines / sibling properties in the same AST scope?
