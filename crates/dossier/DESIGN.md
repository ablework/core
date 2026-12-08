# `crates/dossier` — Tamper-Evident Evidence Store, PoE Quality Model, Taxonomy Pack & Report Engine (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/dossier` unifies findings across every analyzer in `ablework/core` (`geist`, `rules`, `domain`, `pathway`, `unpack`, `secret`, `posture`, `probe`, `cloud`, `traffic`, `canary`) into **tamper-evident, deduplicated, taxonomy-enriched, honest-confidence assessment deliverables** (SARIF 2.1.0, Markdown pentest/bug-bounty reports, JSON/CycloneDX bundles, and verifiable export archives).

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/dossier` improves on it in pure Rust |
|---|---|---|
| `super/ARTEX/evidence` (`store.go`, `exportverify/verify.go`) | Decoupling **permanent finding evidence** from disposable traffic via SHA-256 content-addressed blobs, staging + atomic writes, and detached **export verification** | Integrates directly with `Vault` snapshots (`vault://sandbox@snap/path`) AND `traffic` exchange IDs / `canary` OOB hits, verifying every blob hash before export! |
| `super/ARTEX/report/quality.go` | **Proof-of-Exploit (`PoE`) levels**, explicit verification state, **`counterevidence`** (recording what was tried and failed!), **`report_stale()`** (`evidence_version != report_evidence_version`), and the rule: *"never silently hide an honest gap"* | Brings ARTEX's strongest anti-hallucination / anti-slop discipline natively into `ablework/core` for both automated scanners and AI-assisted reviews. |
| `super/ARTEX/knowledge` (`knowledge.go`, `data/{cwe,wstg,attack}.json`) | Embedded, attributed, offline security taxonomy pack (`CWE`, `OWASP WSTG`, `MITRE ATT&CK`) with exact license notices | Pure-Rust `include_str!` / compile-time indexed lookup + OWASP API Security Top 10 + CVSS 3.1 / 4.0 vector parser & score calculator (zero network!). |
| SARIF 2.1.0 / `DefectDojo` / `Nuclei` Markdown exporter | Industry-standard CI/GitHub Code Scanning integration + clean human-readable reports with `curl` reproducers and highlighted diffs | Single `Quality` + `Evidence` rendering pipeline so Markdown, SARIF, and JSON exports never disagree about severity, verification status, or evidence counts. |

---

## 2. Core Data Model

### 2.1 Finding Record & Quality Descriptor (Adapted from ARTEX `report/quality.go`)
```rust
pub enum PoeLevel {
    Heuristic = 0,       // Pattern / signature lead only
    StaticConfirmed = 1, // AST / taint / schema / config proof in Vault
    BehavioralProof = 2, // Passive/non-intrusive live confirmation (e.g., CORS header, open bucket listing)
    ExploitVerified = 3, // Full active reproduction / OOB callback / multi-session auth bypass diff
}

pub enum VerificationState {
    Unverified,
    Verified,
    Refuted,
    Inconclusive,
}

pub struct FindingQuality {
    pub poe: PoeLevel,
    pub verification: VerificationState,
    pub verification_note: String,
    pub confidence_rationale: String,
    pub counterevidence: String, // What failed or ruled out higher severity — never hidden!
    pub evidence_version: u64,
    pub report_evidence_version: u64,
}
```
- `FindingQuality::is_report_stale()` guarantees that if new evidence or counterevidence is attached after a narrative report was written, every export explicitly flags the report as stale until refreshed.

### 2.2 Immutable Evidence Pinning
An evidence bundle pins heterogeneous artifacts by cryptographic digest so cleaning up noisy raw `traffic` logs never breaks a published finding:
- `EvidenceRef::VaultSpan { sandbox, snapshot, vpath, blob_sha256, span }`
- `EvidenceRef::TrafficExchange { exchange_id, req_sha256, resp_sha256, redacted_curl }`
- `EvidenceRef::CanaryHit { hit_id, protocol, fqdn, raw_sha256 }`
- `EvidenceRef::GraphPath { entity_ids, edge_ids }` (e.g., showing the full attack chain `domain -> website -> endpoint -> finding`)

### 2.3 Offline Taxonomy & Scoring (`knowledge.rs` + `cvss.rs`)
- Embedded, attributed offline packs (keeping upstream MITRE/OWASP license notices):
  - **CWE** (title, description, parent/child hierarchy, remediation summary)
  - **OWASP WSTG** & **OWASP API Top 10** test IDs
  - **MITRE ATT&CK** technique IDs
- Pure-Rust **CVSS v3.1 & v4.0** vector parser + deterministic base score calculation.

---

## 3. Deduplication, Correlation & Exporters

1. **Cross-Crate Deduplication**:
   - Normalizes findings from `geist` (static JS taint), `secret`, `posture`, `probe`, `cloud`, and `unpack` onto canonical `(target_entity_id, rule_or_cwe, canonical_location)` fingerprints so the same bug found statically and confirmed dynamically merges into **one higher-PoE finding** rather than two duplicates.
2. **Exporters (`export/`)**:
   - **SARIF 2.1.0** (`export/sarif.rs`): native GitHub Code Scanning / IDE upload with `partialFingerprints`, CWE tags, and `Vault` source spans.
   - **Markdown Report** (`export/markdown.rs`): executive summary, compound attack-chain Mermaid diagrams from `GraphStore`, per-finding `Quality` badge (`PoE`, `Verification`, `Counterevidence`), sanitized `curl` reproducers, and diff snippets.
   - **Verifiable Archive Bundle** (`export/bundle.rs`): writes `manifest.json` + SHA-256 checksums for every pinned evidence blob + standalone offline `verify_bundle()` check (modeled after ARTEX `evidence/exportverify`).

---

## 4. gRPC Surface (`DossierService`)

- `UpsertFinding` / `AttachEvidence` / `RecordCounterevidence` / `SetVerification`
- `LookupTaxonomy` (offline CWE / WSTG / ATT&CK lookup & search)
- `ScoreCvss`
- `ExportReport` (SARIF / Markdown / Verifiable JSON Bundle)
- `VerifyBundle`

---

## 5. Pure-Rust Dependencies (MIT / Apache-2.0)

- `findings`, `schema`, `graph`, `vault`, `ring` (SHA-256 verification), `rusqlite` (optional standalone dossier DB or stored cleanly inside `Vault` + `GraphStore`), `serde`, `serde_json`.
- Zero network dependencies, zero GPL/MPL dependencies (100% pure static!).

---

## 6. Open Questions for Discussion

1. Should `dossier` store its canonical finding & evidence records inside `GraphStore` + `Vault` (keeping storage consolidated in two primitives) or manage its own SQLite table alongside `graph.sqlite`?
2. Should `dossier` enforce a mandatory **redaction pass** before exporting Markdown/SARIF (masking `Authorization`, `Cookie`, and `crates/secret` tokens by default unless `--include-raw-secrets` is passed)? *(Recommended: redact by default!)*
3. Should we reuse `super/ARTEX/knowledge/data/{cwe,wstg,attack}.json` (with upstream MITRE/OWASP attribution + licenses preserved cleanly) as the initial seed for our offline taxonomy pack?
