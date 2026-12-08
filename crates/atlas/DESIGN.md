# `crates/atlas` — Offline & Adaptive Multi-Ecosystem Vulnerability Advisory Database (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/atlas` is a pure-Rust, SQLite-backed **public vulnerability & advisory matching engine** designed for **multi-ecosystem scale** from day one while keeping its initial default profile lean and fast for **JS/web packages, web servers, and CMSes**.

---

## 1. Boundary: What `atlas` Is (and Isn't)

To avoid conflating three distinct security databases:
1. **`crates/atlas` (This Crate)** — Public **Advisory / CVE / Version-Matching DB**: given detected software (`pkg:npm/nextjs@14.1.0`, `pkg:packagist/laravel/framework@10.0.0`, `Server: nginx/1.18.0`, or a minified JS file SHA-256), answers *"which known CVEs/GHSAs affect it, what is the fix version, is it in CISA KEV, and what is its EPSS exploitation probability?"*
2. **`crates/dossier` (Taxonomy & Findings Store)** — Static offline reference dictionary (`CWE`, `OWASP WSTG`, `MITRE ATT&CK`) + tamper-evident per-target findings, PoE, and counterevidence.
3. **`crates/graph` + `crates/vault`** — Per-target discovered asset graph and immutable file snapshots.

---

## 2. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/atlas` improves on it in pure Rust |
|---|---|---|
| `aquasecurity/trivy-db` & `anchore/grype-db` | Pre-compiled, compact local DB artifact (never committed to Git), multi-ecosystem version range evaluators, distro backport awareness | Single embedded SQLite file (`atlas.sqlite`, using `rusqlite` already in workspace) with atomic swap updates, low WSL RAM usage, and native `GraphStore` / `probe` wiring. |
| `google/osv-scanner` | Clean OSV schema (`introduced` / `fixed` / `last_affected`), per-ecosystem bulk zips (`osv-vulnerabilities.storage.googleapis.com/<Eco>/all.zip`), `api.osv.dev/v1/querybatch` | Zero target leakage in default `OfflineOnly` and `AdaptiveEcosystem` modes; optional thin API cache fallback strictly opt-in. |
| `RetireJS/retire.js` | Mapping minified frontend JS files (SHA-256 hash, filename patterns, comment banners) to exact `npm` package versions | Built-in `js_fingerprints` table resolves opaque web JS blobs in `Vault` -> `pkg:npm/<name>@<ver>` -> OSV SemVer match. |
| CISA KEV + FIRST.org EPSS | Real-world exploitation prioritization (`in_kev` boolean + `epss_score` 0.0–1.0) | Joins every matched CVE with KEV + EPSS locally so actively exploited bugs outrank theoretical CVSS scores. |

---

## 3. Sync & Query Modes (Offline-First + Adaptive)

`atlas` NEVER commits CVE dumps into Git and NEVER leaks target package names over the network during default scans.

### Mode 1 — `OfflineOnly` (Default at Scan Time, 100% Static)
- Opens local `atlas.sqlite` read-only (`VulnAtlas::open(path)`).
- Zero network calls, sub-millisecond indexed lookups, byte-identical deterministic results.

### Mode 2 — `ProfiledSync` (Explicit `SyncFeeds` CLI/RPC)
- **`WebCore` profile (~15–25 MB SQLite — initial default)**:
  - OSV bulk zips: `npm` (frontend/Node/Electron/browser-extension JS) + `Packagist` (PHP/Laravel/Composer)
  - CISA KEV JSON (~1,200 actively exploited CVEs, < 1 MB)
  - FIRST.org EPSS daily CSV (~10 MB)
  - Curated Web/Server/CMS CPE slice (`nginx`, `apache`, `envoy`, `iis`, `openssl`, `php`, `wordpress`, `drupal`, `tomcat`, `spring`, `grafana`, `keycloak`, etc.)
  - RetireJS-style frontend JS file hash & banner index
- **`MultiEcosystem(Vec<Ecosystem>)` profile (future & on-demand)**:
  - Same schema and syncer support `PyPI`, `Go`, `crates.io`, `Maven`, `RubyGems`, `NuGet`, `Pub`, `SwiftURL`, and Linux distros (`Debian`, `Alpine`, `Ubuntu`, `Rocky`, `RedHat`) by pulling each ecosystem's OSV `all.zip` incrementally via HTTP `ETag` / `If-Modified-Since` and swapping `atlas.sqlite.tmp -> atlas.sqlite` atomically.

### Mode 3 — `AdaptiveEcosystem` (Opt-In Smart Local Hydration — Zero Target Leakage)
- When `unpack`, `prism`, or `domain` encounters a package from an ecosystem not yet hydrated in `atlas.sqlite` (e.g., a `requirements.txt` or Go module appears for the first time):
  - `atlas` downloads **that entire ecosystem's OSV zip once** into `atlas.sqlite`, then queries it locally forever.
  - Because the full ecosystem catalog is fetched in bulk, upstream servers never learn *which* packages or versions your target runs.

### Mode 4 — `ThinApiCache` (Strictly Opt-In Lightweight Fallback)
- For ephemeral/CI environments where downloading even a 15 MB zip is unwanted:
  - Queries `https://api.osv.dev/v1/querybatch` for `(ecosystem, package, version)` tuples and caches returned advisories locally in `atlas.sqlite` with TTL.
  - Disabled by default (`allow_remote_query = false`) because individual package names leave the host.

*(Future distribution upgrade — Trivy/Grype pattern: a nightly CI job can publish a pre-compiled `atlas-webcore.sqlite.zst` and `atlas-full.sqlite.zst` artifact to GitHub Releases / OCI so clients download one compressed file in ~2 seconds instead of parsing raw JSON locally.)*

---

## 4. Data Model & SQLite Schema

### Multi-Ecosystem Version Schemes (`version.rs`)
Each `affected_ranges` row declares its `version_scheme` so ecosystem-specific ordering stays exact:
- `SemVer` (`npm`, `crates.io`, `Go`, `NuGet`, `Pub`)
- `EcosystemGeneric` (normalized dotted/alphanumeric fallback for web server/CMS banners & CPEs)
- Future modular comparators (pure Rust, zero C deps): `Pep440` (`PyPI`), `Maven`, `Composer` (`Packagist`), `Deb` (`Debian`/`Ubuntu`), `Apk` (`Alpine`), `Rpm`.

### Compact SQLite Layout (`atlas.sqlite`)
```sql
CREATE TABLE db_meta (
  key   TEXT PRIMARY KEY,          -- schema_version, built_at, feed:<name>:etag, hydrated_ecosystems
  value TEXT NOT NULL
);

CREATE TABLE advisories (
  id           TEXT PRIMARY KEY,   -- canonical ID (GHSA-..., CVE-..., OSV-...)
  aliases_json TEXT NOT NULL,      -- ["CVE-2024-...", "GHSA-..."]
  summary      TEXT NOT NULL,
  severity     TEXT NOT NULL,      -- low | medium | high | critical
  cvss_v3      REAL,
  cvss_v4      REAL,
  cwes_json    TEXT NOT NULL,      -- ["CWE-79", ...]
  published_at TEXT,
  modified_at  TEXT,
  refs_json    TEXT NOT NULL       -- advisory / fix / PoC URLs
);

CREATE TABLE affected_ranges (
  advisory_id   TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  ecosystem     TEXT NOT NULL,     -- "npm", "packagist", "cpe", "pypi", "go", "crates.io", ...
  package_key   TEXT NOT NULL,     -- lowercased package name or "vendor:product" for CPE
  scheme        TEXT NOT NULL,     -- "semver", "pep440", "generic", ...
  introduced    TEXT,              -- inclusive lower bound (NULL = "0")
  fixed         TEXT,              -- exclusive upper bound
  last_affected TEXT               -- inclusive upper bound (when fixed is unknown)
);
CREATE INDEX idx_affected_lookup ON affected_ranges(ecosystem, package_key);

CREATE TABLE cve_enrichment (
  cve_id          TEXT PRIMARY KEY,
  in_kev          INTEGER NOT NULL DEFAULT 0,
  kev_due_date    TEXT,
  epss_score      REAL,            -- 0.0..1.0 (30-day exploitation probability)
  epss_percentile REAL
);

CREATE TABLE tech_aliases (
  source_kind TEXT NOT NULL,       -- "signal" | "http_server" | "x_powered_by" | "js_sha256"
  match_key   TEXT NOT NULL,       -- e.g. "library.jquery", "nginx", "<64-hex-sha256>"
  ecosystem   TEXT NOT NULL,       -- "npm" | "cpe" | "packagist"
  package_key TEXT NOT NULL,       -- "jquery" | "f5:nginx"
  fixed_ver   TEXT,                -- populated for exact JS file hash hits
  PRIMARY KEY (source_kind, match_key)
);
```

---

## 5. Honest Matching Confidence (Eliminating Banner False Positives)

Version matching is only useful if it avoids drowning users in bogus OS-backport alerts:

| Detection Source | Match Confidence | Rationale |
|---|---|---|
| `package.json` / lockfile / Source Map (`unpack`) vs. OSV SemVer | **`High`** | Exact upstream library version, zero OS backports. |
| Minified JS file SHA-256 (`tech_aliases` / RetireJS) vs. OSV SemVer | **`High`** | Cryptographic match to known vulnerable release. |
| JS runtime version banner (`/*! jQuery v3.4.1 */`) vs. OSV SemVer | **`Medium`** | Accurate unless vendor patched inline without changing banner. |
| HTTP `Server: nginx/1.18.0 (Ubuntu)` or `X-Powered-By: PHP/8.1.2` vs. CPE | **`Low`** *(lead)* | Distros (Ubuntu/Debian/RHEL) backport security fixes without bumping the banner version. Marked as an unverified lead (`PoeLevel::Heuristic`) to trigger surgical `crates/probe` template verification! |

---

## 6. Integration With `ablework/core`

```text
domain (`Server:`/`X-Powered-By:`)  ──┐
prism::signal (`library.jquery`)    ──┼──► crates/atlas (offline atlas.sqlite)
unpack (`package.json`, JS hashes)  ──┘          │
                                                 ├──► GraphStore:
                                                 │      advisory:CVE-YYYY-NNNN (kind = "advisory")
                                                 │      tech:<pkg>@<ver> --affected_by--> advisory
                                                 │      properties: cvss, epss, in_kev, fixed_version, confidence
                                                 ├──► crates/probe:
                                                 │      auto-selects YAML CVE verification templates for matched CVEs
                                                 └──► crates/dossier:
                                                        enriches findings with KEV + EPSS priority & fix guidance
```

### gRPC Surface (`AtlasService` in `crates/services`)
- `MatchPackages(MatchPackagesRequest)` — batch lookup of `(ecosystem, name, version)` / PURLs
- `MatchBanner(MatchBannerRequest)` — parse HTTP/TLS product banners (`nginx/1.18.0 (Ubuntu)`) -> CPE leads with honest confidence
- `MatchArtifactHash(MatchArtifactHashRequest)` — lookup JS file SHA-256 via `tech_aliases`
- `LookupAdvisory(LookupAdvisoryRequest)` — full advisory + aliases + KEV + EPSS by CVE/GHSA/OSV ID
- `SyncFeeds(SyncFeedsRequest)` — explicit sync (`WebCore`, `MultiEcosystem`, or `RefreshEnrichment`)
- `GetStatus(GetStatusRequest)` — hydrated ecosystems, advisory counts, last sync timestamps

---

## 7. Pure-Rust Dependencies (MIT / Apache-2.0)

- **Always (offline core):** `rusqlite` (bundled SQLite, already in workspace), `semver`, `serde`, `serde_json`, `schema`, `graph`, `thiserror`, `tracing`.
- **Optional `sync` feature (default on or explicit):** `reqwest` (already in workspace), `zip` (deflate-only, pure Rust), `flate2` (for EPSS `.csv.gz`), `domain::EgressGovernor`.
- Zero GPL/MPL dependencies, zero C network/compression toolchains.

---

## 8. Open Questions for Discussion

1. **Distribution strategy**: Start with direct client-side `SyncFeeds` pulling `osv.dev` + CISA KEV + FIRST EPSS zips into local `atlas.sqlite`, and add pre-compiled nightly `.sqlite.zst` release bundles later once the schema settles?
2. **WordPress / CMS plugins**: OSV covers `npm` and `Packagist` (PHP libraries) well, whereas WordPress *plugin* CVEs mainly live in Patchstack / Wordfence / WPScan (which have API keys or custom feeds). Keep WordPress plugin feeds as a pluggable feed adapter later?
3. **Graph entity kind**: Add `kinds::ADVISORY = "advisory"` and `relations::AFFECTED_BY = "affected_by"` to `crates/schema` so multiple `tech` nodes sharing `CVE-2024-xxxx` link cleanly to one shared `advisory:CVE-2024-xxxx` entity?
