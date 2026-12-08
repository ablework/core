# `crates/traffic` — Embedded MITM Proxy, Exchange/WS/SSE Store, Rewrite Engine & Replay Diff (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/traffic` provides a pure-Rust HTTP/HTTPS/SOCKS5 recording proxy, content-addressed exchange + WebSocket/SSE archive, deterministic match-and-rewrite rules, operator request replay with structural response diffing, and HAR 1.2 import/export — bridging live browser, mobile, and CLI assessment traffic directly into `ablework/core` (`Vault`, `pathway`, `secret`, `posture`, `dossier`).

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/traffic` improves on it in pure Rust |
|---|---|---|
| `super/ARTEX/traffic` (`traffic.go`, `replay.go`, `rewrite/`, `har.go`, `stream.go`) | SQLite exchange index (`exchanges`, `exchange_bodies`, `blob_refs`, `stream_messages` for WebSocket/SSE), content-addressed body blobs, fail-open compiled rewrite rules (`set/replace/delete` headers/body/path/status + `sensitive` redaction), and **single-use replay bypass nonces** (`X-Replay-Nonce`) preventing replay loops! | 100% pure Rust (`hyper` + `tokio-rustls` + `rcgen` + `rusqlite`), zero OpenSSL, native `domain::Scope` enforcement so out-of-scope domains pass through untouched without MITM decryption or recording! |
| `Caido` / `Burp Repeater` / `mitmproxy` | Live request editing/replay, HTTPQL-style filtering, side-by-side response diffing | Exposed as gRPC `TrafficService` (server-streaming live captures + unary Replay/Diff/Search/ExportHar) so any UI, CLI, or AI agent can drive it programmatically. |
| `int3rceptor` / `hudsucker` (Rust) | Clean Rust `hyper` + `tokio-rustls` MITM proxy architecture | Reuses `ablework/core`'s `ring` TLS stack and `EgressGovernor` pacing directly. |

---

## 2. Core Components

```text
Browser / Playwright / Mobile / curl / probe
         │  (HTTP/HTTPS CONNECT or SOCKS5)
         ▼
┌──────────────────────────────────────────────────────────┐
│  crates/traffic                                          │
│  ├── ca.rs       — Ephemeral root CA + LRU per-host leaf │
│  │                 cert minting (`rcgen`, ring)          │
│  ├── proxy.rs    — HTTP/1.1 + HTTP/2 + WS + SSE MITM     │
│  │                 (scope-aware: out-of-scope passthrough│
│  │                 without TLS interception!)            │
│  ├── rewrite.rs  — Compiled match/action rules (request  │
│  │                 & response phases, fail-open, secret  │
│  │                 redaction in traces/snapshots)        │
│  ├── store.rs    — SQLite index + SHA-256 blob store +   │
│  │                 FTS5 body/header search + WS/SSE logs │
│  ├── replay.rs   — Single-use nonce replay through proxy │
│  │                 + structural JSON/HTML/header diff    │
│  └── har.rs      — Lossless HAR 1.2 import & export      │
└──────────────────────────────────────────────────────────┘
         │
         ├──► crates/pathway  (live observed URLs, headers, real JSON req/resp shapes!)
         ├──► crates/secret   (tokens/keys observed in live responses & WS frames)
         ├──► crates/posture  (live CORS/CSP/cookie/JWT/cache-control auditing)
         └──► crates/dossier  (immutable evidence pinning from exchange IDs)
```

### Key Architectural Highlights
1. **Scope-Aware Passthrough (Never MITM Out-of-Scope Traffic)**:
   - On `CONNECT host:port`, consult `domain::Scope::allows_domain(host)` *before* minting a leaf cert. Out-of-scope traffic (e.g., OS updates, personal tabs, third-party IdPs you don't own) tunnels raw TCP untouched and unrecorded.
2. **Full Real-Time Stream Capture (`stream_messages`)**:
   - Records WebSocket text/binary frames (`c2s` / `s2c` direction, opcode, sequence number, timestamp) and Server-Sent Events (`event`, `event_id`, `data`) — feeding `pathway`'s WebSocket/SSE message-type contracts automatically.
3. **Fail-Open Deterministic Rewrite Engine** (modeled after ARTEX `traffic/rewrite`):
   - Matchers: `methods`, `host` (exact or `*.suffix`), `url_regex`, `headers`, `body_regex`, `status` (`404` or `4xx`), `resp_headers`, `resp_body_regex`.
   - Actions: `set_method`, `set_path_query`, `replace_url`, `set_header`, `replace_header`, `delete_header`, `set_body`, `replace_body`, `set_status`.
   - `sensitive: true` masks auth/cookie replacement values in traces and rule snapshots.
   - Strict size caps (`MaxBodySize`, `MaxExpansion`) prevent regex DoS or OOM.
4. **Replay + Structural Diff Engine**:
   - Sends edited requests with a single-use `X-Ablework-Replay-Nonce` header stripped by the proxy (controls whether active rewrite rules apply to the replay, preventing infinite loops).
   - Computes **structural diffs** between baseline and replayed exchanges: status delta, header delta, normalized JSON key/value diff (ignoring volatile timestamps/UUIDs/nonces), line/word diff, and response latency delta.
5. **Offline HAR 1.2 Ingestion**:
   - Even if a user never starts the live proxy, importing a browser/Playwright/Burp `.har` file populates the exact same SQLite + blob store and feeds `pathway`, `secret`, and `posture`.

---

## 3. gRPC Surface (`TrafficService`)

- `StartProxy` / `StopProxy` / `GetCaCert`
- `StreamExchanges` (live tail filtered by host/method/status)
- `QueryExchanges` (paged SQLite + FTS search by host, `url_template`, status, content-type, body substring)
- `GetExchange` (full headers, body range read, and WS/SSE `stream_messages`)
- `SetRewriteRules` / `ListRewriteRules`
- `ReplayRequest` / `DiffExchanges`
- `ImportHar` / `ExportHar`

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `hyper` (`1.x`), `hyper-util`, `tokio-rustls`, `rcgen` (MIT/Apache-2.0, `ring` backend), `rusqlite` (bundled SQLite + FTS5, already in workspace), `tokio-tungstenite` (WebSocket framing), `regex`, `serde`, `serde_json`, `domain` (`Scope`, `EgressGovernor`).

---

## 5. Open Questions for Discussion

1. Should captured JS/HTML response bodies from `traffic` automatically sync into a target `Vault` sandbox (so `worker` automatically deobfuscates every JS bundle seen while browsing!), or only on explicit `CommitToVault` RPC? *(Auto-syncing `application/javascript` & `text/html` for in-scope hosts is a killer workflow!)*
2. Should `traffic` support upstream proxy chaining (e.g., forwarding through Burp or a corporate SOCKS5/HTTP proxy)?
3. Do we want a lightweight deterministic scriptable hook stage (like ARTEX's `traffic/hookvm` sandboxed expression evaluator for computing dynamic HMAC/CSRF headers on replay)?
