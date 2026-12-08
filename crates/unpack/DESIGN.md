# `crates/unpack` — Source Map, Exposed VCS, Client Container & SBOM Reconstructor (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/unpack` takes opaque shipped artifacts and containers — JavaScript **Source Maps (`.js.map`)**, exposed **`.git/` / `.svn/` / `.DS_Store`**, **Electron `.asar`** archives, **Android APK / iOS IPA** hybrid JS bundles (React Native, Capacitor, Cordova, Hermes), and **OCI/Docker layers** — and safely materializes clean, validated source trees directly inside **`Vault`** so `deobfuscate`, `geist`, `pathway`, `signal`, and `secret` immediately analyze them with zero changes to those analyzers.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/unpack` improves on it in pure Rust |
|---|---|---|
| `denandchow/sourcemapper` / `unwebpack-sourcemap` | Reconstruct original Webpack/Vite/Rollup TS/JSX trees from `.js.map` | Writes into `Vault` `VPath` (zero host path-traversal via `../../` in `sources[]`), handles inline `data:` maps, `SourceMap:` HTTP headers, and preserves `derived_from` provenance to the minified bundle. |
| `arthaud/git-dumper` / `internetwache/GitTools` | Reconstruct exposed `/.git/` repos (`HEAD`, `index`, `logs/HEAD`, refs, loose objects, packfiles) | Pure-Rust `flate2` + git object/index/pack parser governed by `domain::Scope` + `EgressGovernor` + `BotCheckpoint`, writing reconstructed worktree + commit history safely into `Vault` (zero `.git/hooks` RCE risk!). |
| `electron/asar` | Unpack Electron `app.asar` desktop apps | Pure-Rust ASAR header JSON + slice extractor feeding `geist` (`Env::Electron` already exists in `crates/geist`!). |
| `apiaxess` / `jadx` / `hermes-dec` (JS slice) | Extract embedded JS bundles, configs, deep links, and manifests from APKs/IPAs | Pure-Rust ZIP + `AndroidManifest.xml` (AXML) / `Info.plist` + `assets/index.android.bundle` / `www/` / `google-services.json` extractor directly into `Vault`. |
| `RetireJS/retire.js` / `osv-scanner` | Identify vulnerable client-side JS libraries & versions | Extracts versions from reconstructed `package.json`, `package-lock.json`, Webpack license banners, and known file SHA-256 / AST signatures into CycloneDX-compatible SBOM + `GraphStore` `tech` / `finding` nodes. |

---

## 2. Core Data Model & Architecture

```text
Inputs (Vault blobs / local archives / opt-in HTTP URLs)
   ├── sourcemap.rs   — Source Map v3 JSON + inline data: URI + optional remote .map fetch
   ├── git_dump.rs    — Pure-Rust .git/ index, loose objects, packfiles, commit log walker (opt-in active)
   ├── asar.rs        — Electron .asar binary pickle header + file extractor (pure static)
   ├── mobile.rs      — APK/IPA ZIP extractor: AXML/Info.plist, assets/www JS, firebase/env configs (pure static)
   ├── ds_store.rs    — macOS .DS_Store B-tree directory listing parser (pure static)
   └── sbom.rs        — Client library/version inventory (package.json, banners, hashes -> OSV lookup format)
          ↓
   Vault (recovered/<kind>/<origin>/<sanitized-vpath> + Derivation metadata)
          ↓
   GraphStore (artifact --derived_from--> artifact, website --uses--> tech:<pkg>@<ver>, finding)
```

### Key Safety Invariants
1. **Zero Host Filesystem Extraction**: Every unpacked file path is sanitized into `vault::VPath` — malicious `sources: ["../../../../etc/cron.d/pwn"]` inside a `.js.map` or crafted `.asar`/ZIP entry can never escape `Vault`.
2. **Zero Git Execution**: Never invokes `git` CLI (`git checkout` on untrusted `.git/config` with `core.fsmonitor` / `core.sshCommand` is a classic RCE vector). Pure-Rust parsing of `HEAD`, `refs`, `index` v2/v3/v4, zlib loose objects, and `.pack`/`.idx` v2 eliminates that entire attack class.
3. **Decompression Bomb & Quota Guards**: Enforces per-file and total unpacked byte/entry caps matching `vault::Limits` (preventing ZIP bombs / huge source-map explosions).
4. **Static-by-Default**: Parsing local/Vault `.js.map`, `.asar`, APK/IPA, `.DS_Store`, and SBOMs is 100% static/offline. Remote `.map` fetching and `/.git/` dumping require explicit `ReconMode::Full` + `domain::Scope` + `EgressGovernor`.

---

## 3. Vault, Graph & gRPC Integration

- **Vault layout**:
  - `recovered/sourcemap/<host>/<bundle>/<original-path>` (`Kind::Recovered`, `Derivation::new("sourcemap", ...)`)
  - `recovered/git/<host>/<branch-or-commit>/<path>`
  - `recovered/asar/<app>/<path>`
  - `recovered/mobile/<bundle-id>/<path>`
  - `reports/<target>/sbom.json`
- **Graph emission (`schema`)**:
  - `artifact:sha256:<recovered>` `--derived_from-->` `artifact:sha256:<source-bundle>`
  - `website` / `artifact` `--uses-->` `tech:npm.<pkg>@<version>`
  - `finding` (exposed `.git/`, exposed production source maps leaking original TS/secrets, vulnerable JS library CVE) `--found_in-->` `website` / `artifact`
- **gRPC**: `UnpackService` (`UnpackSourceMap`, `DumpExposedGit`, `UnpackContainer`, `ExtractSbom`) or triggered automatically by `worker` whenever `domain::web` records a `source_map_url`.

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `flate2` (zlib inflate for git objects & PNG/gzip)
- `zip` (already standard MIT, pure Rust with `deflate` only — no bzip2/zstd C deps needed)
- `base64`, `serde`, `serde_json`, `sha1` / `ring` (already in workspace)
- Zero C toolchains, zero GPL/MPL dependencies.

---

## 5. Open Questions for Discussion

1. Should `crates/unpack` absorb browser-extension unpacking or stay cleanly separate from `crates/ext` (which already handles Chrome/Firefox/Edge/Safari stores, CRX/XPI, and extension manifests)? *(Recommended: keep `ext` specialized for browser extensions and let `unpack` handle web source maps, `.git`, `.asar`, APK/IPA, and `.DS_Store`.)*
2. For `git_dump`, should we reconstruct only `HEAD` + `index` by default, with an explicit opt-in flag (`walk_history: true`, bounded `max_commits`) to also scan deleted commits for secrets via `crates/secret`?
3. For SBOM CVE matching, should we ship an offline version-range pack (like `RetireJS` JSON rules) or support optional OSV.dev batch API queries?
