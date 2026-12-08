# `crates/cloud` — Multi-Cloud Storage & BaaS Exposure Auditor (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/cloud` discovers and audits cloud storage buckets, serverless endpoints, and Backend-as-a-Service (BaaS) instances tied to a target organization — **AWS S3 / Cognito / CloudFront**, **GCP Storage / Firebase (Realtime DB, Firestore, Remote Config)**, **Azure Blob / App Services**, **Cloudflare R2**, **Supabase (PostgREST / Storage / RLS)**, and **Algolia** — starting from passive leads already harvested from `domain` (DNS/CNAMEs/CT), `pathway` (third-party URLs in JS), and `secret` (client keys/configs in JS), plus opt-in keyword permutations.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/cloud` improves on it in pure Rust |
|---|---|---|
| `initstring/cloud_enum` | Multi-cloud keyword + mutation enumeration across AWS, Azure, and GCP | Seeds mutations automatically from **real evidence** (apex domain, org name from RDAP/TLS, CNAME targets, JS bundle identifiers) instead of blind guessing alone. |
| `sa7mon/S3Scanner` | Safe read/list/ACL permission verification for S3 and S3-compatible stores (R2, DigitalOcean Spaces, GCS XML API) | Strictly **non-destructive read-only** checks (`HEAD` / `GET` listing, ACL read — NEVER writes/uploads test objects by default!). |
| `open-firebase/openfirebase` | Extracting `firebaseConfig` (`apiKey`, `projectId`, `databaseURL`, `storageBucket`) and auditing Realtime DB (`/.json?shallow=true`), Firestore rules, Storage, and Remote Config | Pairs natively with `crates/secret` (which extracts complete `firebaseConfig` / `supabaseClient` AST objects from deobfuscated JS in `Vault`!). |
| Supabase / PostgREST / Algolia recon scripts | Checking OpenAPI schema exposure at `/rest/v1/` with discovered `anon` JWT key to audit Row-Level Security (RLS), and listing Algolia indexes with search-only keys | Models every exposed bucket, Firebase DB, or Supabase table directly in `GraphStore` with provenance back to the exact JS bundle that leaked the config. |

---

## 2. Two Operating Modes

### Mode A — Passive Extraction (100% Static, Zero Network)
Scans `Vault` artifacts, `pathway` third-party URLs, `domain::DnsReport` CNAMEs, and `secret` findings to build a normalized **Cloud Asset Inventory**:
- S3 buckets (`<bucket>.s3.<region>.amazonaws.com`, `s3.amazonaws.com/<bucket>`)
- GCS buckets (`storage.googleapis.com/<bucket>`, `<bucket>.storage.googleapis.com`)
- Azure Blob / Static Websites (`<acct>.blob.core.windows.net/<container>`, `<acct>.z13.web.core.windows.net`)
- Cloudflare R2 (`pub-*.r2.dev`) & DigitalOcean Spaces (`*.digitaloceanspaces.com`)
- Firebase (`*.firebaseio.com`, `*.firebasedatabase.app`, `*.appspot.com`, `firebaseConfig` objects)
- Supabase (`https://<ref>.supabase.co` + `anon` JWT)
- AWS Cognito (`<region>:<uuid>` Identity Pool IDs, User Pool IDs)
- Algolia (`<appId>-dsn.algolia.net` + API key + index names)

### Mode B — Opt-In Governed Exposure Verification (`ReconMode::Full` + Explicit `allow_cloud_checks`)
Routed through `EgressGovernor` (note: cloud endpoints live on provider domains like `s3.amazonaws.com` or `*.firebaseio.com`, so `cloud` requires an explicit `CloudScope` listing allowed providers/assets rather than bypassing `domain::Scope`!):
- **Object Storage (S3 / GCS / Azure Blob / R2)**: `HEAD` existence check + bounded `GET ?list-type=2&max-keys=10` (checks whether public directory listing is open without downloading huge objects). Never writes/deletes!
- **Firebase**: `GET /.json?shallow=true` (shallow check avoids downloading multi-GB dumps!) + Remote Config + Firestore collection probe for collections referenced in JS AST.
- **Supabase**: `GET /rest/v1/` (with discovered `apikey` / `Authorization: Bearer <anon>`) parses returned PostgREST OpenAPI spec -> lists tables/RPCs exposed to anonymous role, then `HEAD /rest/v1/<table>` with `Prefer: count=exact` to report exposed row counts without exfiltrating user PII!
- **Algolia**: `GET /1/indexes` (if key has `listIndexes`) or metadata check on JS-referenced index names.
- **Optional Keyword Permutations**: opt-in `cloud_enum`-style name generation (`<org>-prod`, `<org>-backup`, `<org>-uploads`, `<org>-dev`) bounded by strict request caps.

---

## 3. Schema & Graph Integration

- New canonical kinds in `crates/schema`:
  - `kinds::CLOUD_RESOURCE = "cloud_resource"` (e.g., `cloud_resource:aws.s3:<bucket>`, `cloud_resource:firebase.rtdb:<project>`, `cloud_resource:supabase:<ref>`)
- Edges:
  - `website` / `artifact` `--uses-->` `cloud_resource`
  - `domain` `--cname_to-->` `cloud_resource`
  - `finding` (public bucket listing, open Firebase RTDB, unguarded Supabase RLS table) `--found_in-->` `cloud_resource`
- Full inspection metadata saved in `Vault` (`reports/<target>/cloud.json`).

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `domain` (`EgressGovernor`, `DnsReport`), `pathway`, `secret`, `schema`, `graph`, `findings`, `vault`
- `reqwest`, `quick-xml` (MIT — parsing S3/GCS/Azure XML bucket listings cleanly), `serde`, `serde_json`.

---

## 5. Open Questions for Discussion

1. Because cloud resources are hosted on third-party domains (`s3.amazonaws.com`, `*.supabase.co`, `*.firebaseio.com`), should `CloudScope` explicitly require either (a) **evidence-linked assets only** (only probe buckets/projects explicitly referenced by an in-scope target's JS/DNS!) or (b) opt-in keyword enumeration? *(Recommended: default to evidence-linked only; require an explicit flag for keyword brute-forcing.)*
2. Should `crates/cloud` stay strictly read-only (`HEAD` / `shallow=true` / `max-keys=10` / `Prefer: count=exact`) so it never writes data to or bulk-downloads PII from third-party cloud infrastructure? *(Strongly recommended: yes!)*
