# `crates/canary` — Self-Hosted Out-of-Band (OOB) Interaction Collector (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/canary` is a lightweight, self-hosted, pure-Rust Out-of-Band (OOB) interaction server and client (like `projectdiscovery/interactsh` or Burp Collaborator) for confirming blind vulnerabilities — **Blind SSRF, Blind XXE, Blind XSS, Blind SSTI/CMDi, DNS exfiltration, and email-header injection** — without sending target telemetry to third-party public OOB servers.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/canary` improves on it in pure Rust |
|---|---|---|
| `projectdiscovery/interactsh` | Correlation subdomain minting (`<id>.oob.example.com`), multi-protocol listeners (DNS, HTTP/HTTPS, SMTP), polling/streaming hits back to scanner | Single pure-Rust crate reusing `hickory-proto` (already in workspace!) + `hyper` + `tokio-rustls` + `rcgen`, exposing live gRPC `CanaryService` streaming directly into `services`, `probe`, `traffic`, and `dossier`! |
| Burp Collaborator | Cryptographically correlated tokens tied directly to the originating HTTP request & finding | HMAC-tagged correlation IDs prevent spoofed/scanner noise from creating false-positive hits; every verified hit automatically pins itself to the triggering `traffic` exchange ID and `finding` in `GraphStore`! |
| `rbndr` / `singularity` | Authorized DNS rebinding responder (alternating public/target IP on TTL=0 queries) | Strictly opt-in (`allow_rebinding: true` + explicit authorized target IP) for verifying SSRF DNS-rebinding defenses safely. |

---

## 2. Architecture

```text
crates/probe / crates/traffic / Operator
   │  1. MintCanary(label, exchange_id, ttl) -> "k9x4m2p8a1b2.oob.yourdomain.com"
   │  2. Inject canary URL/host into target request (SSRF / XXE / Blind XSS / Host header)
   ▼
Target Server / Backend Worker / Browser
   │  3. Triggers DNS lookup, HTTP(S) callback, or SMTP connection
   ▼
crates/canary (Listener Daemon or Embedded in `services`)
   ├── token.rs   — Compact base32 correlation IDs with truncated HMAC-SHA256 tag
   │                (rejects random internet scanner noise with zero DB bloat!)
   ├── dns.rs     — Pure-Rust UDP + TCP authoritative DNS server (`hickory-proto`):
   │                responds to A / AAAA / TXT / NS / CNAME / MX + captures full query & QNAME labels
   ├── http.rs    — Pure-Rust HTTP/HTTPS listener (`hyper` + `tokio-rustls`):
   │                captures method, path, headers, body, SNI, source IP, TLS fingerprint
   ├── smtp.rs    — Minimal SMTP capture listener (`EHLO`, `MAIL FROM`, `RCPT TO`, `DATA`)
   └── store.rs   — Bounded ring-buffer + SQLite persistence + `tokio::sync::broadcast` stream
   │
   ▼
4. Streams `CanaryHit` over gRPC (`CanaryService::StreamHits`)
   └──► Links hit to originating `traffic` exchange + elevates `dossier` PoE level to Verified!
```

### Key Design Details
1. **Anti-Spoof Correlation IDs**:
   - Subdomain format: `<10-char-token><6-char-hmac-tag>.<base-domain>` (case-insensitive RFC 1035 base32, survives DNS lowercasing/0x20 randomization!).
   - Optional data-exfil prefix labels: `<exfil-hex>.<token><tag>.<base-domain>` are captured and decoded while still validating `<token><tag>`.
2. **Self-Contained & Zero External SaaS**:
   - Operators run `canary` on their own delegated domain (`NS` pointing to their VPS) or on a private internal network for lab/staging assessments — zero sensitive target headers/IPs ever touch third-party Collaborator servers.
3. **Strict Resource Bounds**:
   - Caps per-hit body size (e.g., 64 KiB), total stored hits, and per-source-IP rate limit so an open DNS/HTTP listener cannot be abused as an amplification vector or OOM target.
   - Authoritative DNS server answers **only** for its configured `<base-domain>` (refuses recursion `RA=0`, `REFUSED` for unrelated zones — never an open resolver!).

---

## 3. gRPC Surface (`CanaryService`)

- `MintCanary(MintCanaryRequest)` -> `{ id, fqdn, http_url, https_url, expires_at }`
- `StreamHits(StreamHitsRequest)` -> `stream CanaryHit` (real-time notifications for `probe` and UIs)
- `ListHits(ListHitsRequest)` -> historical hits for a correlation ID or assessment tag
- `RevokeCanary(RevokeCanaryRequest)`

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `hickory-proto` (already in workspace!), `hyper`, `tokio`, `tokio-rustls`, `ring` (HMAC-SHA256), `rusqlite` (already in workspace), `serde`, `serde_json`, `tracing`.
- Zero GPL/MPL dependencies.

---

## 5. Open Questions for Discussion

1. Should `crates/canary` support **both** a self-hosted mode (binding UDP/TCP 53, 80, 443, 25 on an operator VPS) **and** a client adapter to talk to an already-deployed `interactsh` server if an operator prefers not to manage DNS NS delegation?
2. Should `CanaryHit` payloads automatically be persisted into `crates/dossier` evidence blobs when linked to a finding? *(Recommended: yes — an OOB DNS/HTTP callback with timestamp + source IP + raw request is gold-standard PoE!)*
3. Should DNS rebinding responses (`allow_rebinding`) be split behind a separate opt-in Cargo feature + explicit runtime allowlist so standard deployments never emit private-IP DNS records?
