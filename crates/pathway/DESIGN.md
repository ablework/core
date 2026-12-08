# `crates/pathway` — Design Notes (Draft for Discussion)

> Status: **Brainstorming / Not yet created as a workspace crate**
> Date: `2026-12-08`

`crates/pathway` models, extracts, normalizes, and links every reachable URL, HTTP endpoint, RPC operation, real-time channel, legacy CGI/PHP handler, and client-side application route across the targets discovered by `ablework/core`.

---

## 1. Purpose & Position in `ablework/core`

### What Already Exists
- **`crates/domain`**: Discovers subdomains, resolves DNS, inspects TLS/RDAP, runs governed HTTP web probes (`egress.rs`, `web.rs`), and harvests raw HTML/JS into `Vault`.
- **`crates/deobfuscate` + `crates/syntax`**: Parses JS/TS/JSX/TSX via Oxc and deobfuscates/splits bundles inside `Vault` into readable modules.
- **`crates/signal`**: Already detects client library markers (`axios`, `graphql`, `websocket`) as fingerprints.
- **`crates/schema`**: Reserves `kinds::ENDPOINT = "endpoint"` and relations (`EXPOSES` / `REFERENCES` / `FOUND_IN`), without defining endpoint extraction yet.
- **`crates/graph` + `crates/vault` + `crates/worker`**: Persists sandboxes, snapshots, artifacts, and entities/edges over gRPC (`services`).

### What Is Missing (`crates/pathway`)
Raw URL strings are not enough: `/api/users/1042/orders` and `/api/users/8819/orders` would explode into thousands of duplicate graph nodes while hiding HTTP methods, headers, request/response field shapes, auth hints, file uploads, and multiplexed RPC operations (GraphQL, JSON-RPC, gRPC, SOAP, PHP `admin-ajax.php?action=...`).

`crates/pathway` closes the end-to-end loop:

```text
domain (hosts + initial HTML/JS -> Vault)
   ↓
worker (deobfuscate & split JS bundles in Vault)
   ↓
pathway (JS/TS AST + HTML/Forms + Specs + optional Passive/Active crawl)
   ↓
graph (website --exposes--> endpoint <--references-- artifact) + Vault (reports/.../pathways.json)
   ↓
geist / future dynamic testers (exact method, path slots, params, body shape, auth, uploads)
```

---

## 2. Canonical `Pathway` Data Model

Instead of modeling bare URLs, treat each discovered entry as a **canonical communication contract**:

### 2.1 Identity & Path-Template Normalization
- **Origin**: `scheme://host[:port]` (or linked relative to a parent `website` entity when discovered from static code).
- **Parameterized path template**: Normalize concrete runtime IDs and code template syntax into canonical slots while keeping raw observed URLs only inside evidence/examples:
  - Runtime IDs: numeric segments (`/1042` -> `/{id}`), UUIDs, ULIDs, long hex digests, JWT/base64-like tokens.
  - Code templates: Express/Fastify `:id`, Next.js/SvelteKit `[id]` / `[...slug]`, JS interpolation `${userId}`, Flask/OpenAPI `<int:id>` -> `{id}` / `{slug}`.
  - Preserve static routing keys verbatim (e.g., `/api/v1/users/{id}/orders`).

### 2.2 Protocol & Application Style Taxonomy
- **REST / HTTP**: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`
- **GraphQL**: endpoint URL + operation type (`query` | `mutation` | `subscription`) + `operationName` + variables (input schema) + selection set (response shape) + persisted query hashes (APQ / Relay).
- **gRPC / gRPC-Web / Connect**: `/<package>.<Service>/<Method>` + request/response protobuf message field trees.
- **WebSockets & SSE**: `ws://` / `wss://`, `EventSource`, Socket.IO, SignalR, GraphQL-WS channels + outbound/inbound event names (e.g., `socket.emit("msg:send", {...})`).
- **SOAP / XML-RPC / JSON-RPC**: WSDL service/port/operation, `SOAPAction` header, XML envelopes, and JSON-RPC `method` discriminator (avoiding collapsing multiplexed `POST /rpc` endpoints into one node).
- **Modern Meta-Framework RPCs**:
  - Next.js Server Actions (`Next-Action` header + action ID) and RSC/Flight payloads (`?_rsc=...`)
  - tRPC (`/api/trpc/<router.procedure>`)
  - Inertia, Livewire, HTMX (`hx-get`, `hx-post`, `hx-put`, `hx-delete`, `hx-patch`)
- **Classic / Legacy Web Apps**:
  - **PHP**: `index.php?page=admin&action=edit`, WordPress `admin-ajax.php?action=...`, `wp-json/...`, `xmlrpc.php`, `PATH_INFO` (`/index.php/users/5`), PHP bracket parameters (`ids[]`, `filter[role]=admin`).
  - **CGI**: `/cgi-bin/*.cgi|pl|sh|py`, semicolon-separated query parameters (`?a=1;b=2`).
  - **ASP.NET / Java / Struts**: `.aspx` (`__VIEWSTATE`, `__EVENTTARGET`), `.asmx` / `.ashx`, `.do` / `.action`, matrix parameters (`/items;jsessionid=...;color=red`).
- **Client-Side / SPA Navigation Routes**: React Router, Vue Router, Angular Router, Next/Nuxt/SvelteKit manifests (`/#/...`, `history.pushState`) — key for finding privileged UI views (`/admin`, `/billing`, `/impersonate`).

### 2.3 What It Sends (Inputs) & Receives (Outputs)
- **Inputs**:
  - Path parameters (`name`, inferred kind: `int` / `uuid` / `hex` / `string`).
  - Query parameters (`name`, repeated / bracket / matrix flags, observed literal/enum/default values).
  - Headers & auth hints (`Authorization` bearer/basic, `X-API-Key`, `X-CSRF-Token`, `SOAPAction`, `Content-Type`, custom `X-*`).
  - Cookies & credentials (`credentials: "include"`, `withCredentials: true`, hidden HTML CSRF fields).
  - Request body: encoding (`json`, `form-urlencoded`, `multipart/form-data`, `xml`, `graphql`, `grpc-web`, `text`, `binary`), file-upload flags (`<input type="file">`, `FormData.append`), and a recursive **field tree** (field name, inferred type, nested objects/arrays, observed literal values).
- **Outputs**:
  - Status codes & redirect targets.
  - Response `Content-Type` and recursive **response field tree**, sourced from OpenAPI/WSDL/GraphQL selection sets, live probes, **or static reverse-inference from JS destructuring and property reads on `await res.json()` / `resp.data.user.role`**.
- **Provenance & Security Hints**:
  - Extraction source + Vault artifact/snapshot span + confidence score (high for specs & typed AST call sites, lower for standalone string literals).
  - Attack-surface flags: `is_state_changing`, `accepts_upload`, `requires_auth_hint`, sensitive parameter hints (`url`/`redirect`/`next`/`file`/`path`/`cmd`/`query`/`template`).

---

## 3. Five-Tier Collection Architecture

### Tier 1 — Pure-Static JS/TS AST Extraction (Zero Network)
Runs on deobfuscated & split bundles in `Vault` using `syntax` (Oxc AST):
- HTTP clients: `fetch()`, `Request`, `axios` (**including tracking `axios.create({ baseURL, headers })` instances**), `XMLHttpRequest.open/send/setRequestHeader`, `$.ajax` / `$.get` / `$.post`, `navigator.sendBeacon`.
- Real-time: `new WebSocket(...)` / `.send`, `new EventSource(...)`, Socket.IO `.on` / `.emit`.
- Template & URL builders: resolving `` `${API_BASE}/v1/users/${id}?tab=${tab}` ``, `new URL(...)`, `URLSearchParams`.
- Typed RPCs & schemas: GraphQL (`gql` tagged templates, query strings, `operationName`), gRPC-Web `MethodDescriptor`, tRPC client calls, Next.js `_buildManifest` / Server Actions, React/Vue/Angular route definitions, Zod / Yup / TypeScript interfaces near request/response sites.
- **Response-shape reverse inference**: inspect `res.json()` / `resp.data` destructuring and property accesses to learn expected response fields statically.

### Tier 2 — Pure-Static HTML & Classic Web Extraction (Zero Network)
Runs on captured HTML pages in `Vault`:
- `<form action method enctype>` and all `<input>`, `<select>`, `<textarea>`, `<button formaction>`, hidden CSRF tokens, and `<input type="file">`.
- Navigation & embeds: `<a href>`, `<area href>`, `<iframe src>`, `<base href>`, `<meta http-equiv="refresh">`.
- Interactive HTML frameworks: HTMX (`hx-get`, `hx-post`, `hx-put`, `hx-patch`, `hx-delete`, `hx-vals`, `hx-headers`), Livewire, Alpine/Stimulus endpoints.
- Inline `<script>` blocks and classic PHP / CGI / `.aspx` / `.do` query forms.

### Tier 3 — API Specs, Manifests & Traffic Archives (Static or Light Fetch)
- OpenAPI 3.x / Swagger 2.0 (JSON / YAML)
- GraphQL SDL & Introspection JSON responses
- SOAP WSDL & XSD schemas
- `.proto` descriptors & gRPC reflection dumps
- `robots.txt`, `sitemap.xml`, `/.well-known/*` (`openid-configuration`, `assetlinks.json`, `apple-app-site-association`, `security.txt`)
- HAR / HTTP proxy traffic imports

### Tier 4 — Passive Historical Archives (Opt-In, Zero Target Traffic)
- Wayback Machine CDX API, Common Crawl, URLScan
- Recovers unlinked legacy `.php` / `.cgi` scripts, deprecated `/v1/` endpoints, and historical query parameter names (`?debug=`, `?redirect=`, `?file=`).

### Tier 5 — Governed Active Crawling & Probing (Opt-In Network)
Reuses `domain::Scope`, `domain::ReconMode`, `domain::EgressGovernor` (`NoiseProfile`), `detect_bot_checkpoint`, and `WebFetcher`:
- Depth/budget-limited HTML spider that feeds newly discovered `<script src>` URLs back into `Vault` (so `worker` can deobfuscate newly found JS and feed it back into Tier 1).
- Well-known API/spec checks (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphql`, `/?wsdl`, `/robots.txt`, `/sitemap.xml`).
- `OPTIONS` method probing & opt-in path/parameter discovery under strict per-host pacing.

---

## 4. Advanced Capabilities Unique to `ablework/core`

Because `pathway` runs over **deobfuscated Oxc ASTs** alongside `Vault` snapshot history, `GraphStore`, and `geist`, it can go far beyond regex URL scrapers (`LinkFinder`, `katana`, `gau`, `jsluice`):

1. **Lazy-Chunk Manifest Harvesting**: Extract Webpack/Vite/Next.js/Turbopack/Parcel chunk maps (`chunkId -> hash.js`, `_buildManifest.js`, dynamic `import(...)`) from entrypoint JS bundles and feed unvisited admin/billing/internal chunks straight back into `domain` -> `Vault` -> `deobfuscate` -> `pathway` without needing credentials or a browser.
2. **Client-Side Role, Auth & Feature-Flag Guards**: Attach dominating AST branch predicates (`if (user.role === 'admin')`, `<RequirePermission perm="billing:override" />`, `flags.betaImpersonate`) to each `Pathway` to rank **BFLA / IDOR** candidates automatically.
3. **Client Wrapper & Interceptor Profiles**: Model `axios.create({ baseURL, withCredentials })`, wrapper helpers, runtime config (`window.__ENV__`, `import.meta.env`, `NEXT_PUBLIC_*`), CSRF headers, and **request-signing / payload-encryption interceptors** (`X-Signature`, `X-Timestamp`, `X-Nonce`, HMAC/AES helpers pointing to the Vault span). Every call site inherits the profile cleanly.
4. **Cross-Source & Temporal Schema Diffing**:
   - *Shadow surface*: endpoints or fields observed in JS AST or Wayback but absent from `/openapi.json` flag **undocumented endpoints & Mass Assignment candidates**.
   - *Snapshot / environment diff*: diffing `Vault` Snapshot `N-1` vs `N` or `staging` vs `prod` surfaces newly shipped routes and retired-UI / still-live legacy endpoints.
5. **Endpoint-to-Endpoint Dataflow (`feeds_into`)**: Match inferred response field names/bindings to downstream request parameters/headers (`POST /auth/login` -> `{ token }` -> `POST /uploads/presign` -> `{ uploadUrl }` -> `PATCH /users/me`) to build an API workflow graph.
6. **Client-Server Taint Bridge (`pathway` <-> `geist`)**:
   - **Client-Side Path Traversal (CSPT)**: flag `` fetch(`/api/users/${id}/avatar`) `` where `id` comes from `location.search` / router params without `encodeURIComponent`.
   - **Response-to-Sink**: link specific backend endpoints whose `res.json()` fields flow into `geist` DOM sinks (`innerHTML`, `eval`, `location.href`).
7. **Third-Party Sinks & Non-HTTP Deep Links**: Never discard out-of-scope references — classify cloud/BaaS endpoints (S3/GCS/Azure/R2 presigned URLs, Firebase, Supabase, Algolia, Stripe) for `crates/cloud`, custom URI schemes (`myapp://oauth/callback`, `electron://`, `vscode://`) for OAuth/desktop handler bugs, and CORS/method-override quirks (`_method=DELETE`, `X-HTTP-Method-Override`, `text/plain` POSTs).

---

## 5. Storage & Graph Mapping

- **Full Payload in `Vault`**: Write complete normalized contracts, parameter trees, sample values, and AST/HTML provenance into sandbox reports (`reports/<origin>/pathways.json`).
- **Query Index in `GraphStore`**: Emit concise `endpoint` entities (`schema::kinds::ENDPOINT`) plus edges:
  - `website --exposes--> endpoint`
  - `endpoint <--references-- artifact` (links endpoint back to the JS bundle/module where it was discovered)
  - Searchable properties on `endpoint`: `protocol`, `method`, `path_template`, `operation`, `param_names`, `has_body`, `has_upload`, `auth_hint`.

---

## 6. Open Design Decisions (To Discuss Later)

1. **Crate boundary (`static-only` vs. `all-in-one`)**:
   - *Option A*: `crates/pathway` owns the model + static extractors (Tiers 1–3) + active/passive network collectors (Tiers 4–5, reusing `domain::Scope`/`EgressGovernor`) + gRPC `PathwayService`.
   - *Option B*: `crates/pathway` stays 100% static/offline (zero `reqwest`, runnable directly in `worker`), while `domain` handles network crawling/archives into `Vault`.
2. **Delivery phasing (`v1` vs. `v2`)**:
   - Ship Core v1 first (Model + Template Normalizer + Tier 1 JS AST + Tier 2 HTML/Forms + OpenAPI/`robots`/`sitemap` + Graph emission), or scaffold all protocol parsers (WSDL/SOAP, gRPC-Web/Proto, HAR, Wayback CDX, active spider) up front?
3. **Graph Entity ID granularity for multiplexed protocols**:
   - Include discriminating operation keys in `EntityId` for protocols that share one URL? Examples:
     - REST: `endpoint:http:POST:https://app.com/api/users/{id}`
     - GraphQL: `endpoint:graphql:https://app.com/graphql#mutation:updateRole`
     - JSON-RPC / SOAP / PHP `action=`: `endpoint:rpc:https://app.com/admin-ajax.php#deleteUser`
4. **`Vault` vs. `GraphStore` split**:
   - Confirm keeping full nested request/response field schemas in `Vault` JSON and only flat queryable summaries on `GraphStore` `endpoint` nodes.
