# `crates/posture` — HTTP Security Posture, Auth Token (JWT/OAuth/CORS/CSP) & Takeover Auditor (Design Draft)

> Status: **Brainstorming / Not yet added to workspace `Cargo.toml`**
> Date: `2026-12-08`

`crates/posture` performs high-signal, low-noise security auditing across the HTTP headers, CSP policies, CORS behavior, cookies, JWT/OAuth2/OIDC tokens, WAF fingerprints, and dangling DNS CNAMEs already collected by `domain`, `pathway`, and `traffic`. Roughly **80% runs 100% statically** on already-captured data; the remaining 20% uses tiny, surgical opt-in probes under `domain::Scope` + `EgressGovernor`.

---

## 1. Inspiration & Open-Source Prior Art

| Tool | What we take | How `crates/posture` improves on it in pure Rust |
|---|---|---|
| `google/csp-evaluator` | Complete CSP Level 3 directive parser + bypass analysis (`unsafe-inline`, `unsafe-eval`, script-gadget CDN allowlists, missing `object-src`/`base-uri`, nonce/hash reuse) | Pure-Rust deterministic evaluator running statically on every captured HTML/HTTP response (both `Content-Security-Policy` headers AND `<meta http-equiv="Content-Security-Policy">` tags!). |
| `s0md3v/Corsy` | Targeted CORS misconfiguration checks (reflected arbitrary origin, `null` origin, prefix/suffix regex flaws `acme.com.evil.test` / `notacme.com`, subdomain wildcard + credentials) | Static check on captured responses first + opt-in 5-request surgical probe suite per unique origin/API endpoint under `EgressGovernor`. |
| `ticarpi/jwt_tool` | JWT structural & cryptographic misuse analysis (`alg: none`, `jwk`/`jku`/`x5u`/`kid` header injection risks, weak/missing claims, key confusion RS256->HS256 readiness, optional offline tiny-wordlist HMAC check) | Pure-Rust `ring`/base64url analyzer running offline on every JWT found in `traffic`, `secret`, or `pathway`; active tampering stays strictly opt-in. |
| `LukaSankoid/subzy` / `EdOverflow/can-i-take-over-xyz` | Subdomain takeover CNAME + HTTP response body fingerprint matching | Directly consumes `domain::DnsReport::dangling_cname` + `cname` + `WebProbeReport` body — zero redundant DNS work! |
| `EnableSecurity/wafw00f` | WAF / CDN / reverse-proxy fingerprinting | Extends `domain::egress::detect_bot_checkpoint` from challenge pages to passive & light-active WAF/CDN identification (Cloudflare, Akamai, Fastly, AWS CloudFront/WAF, Imperva, F5 BIG-IP, Sucuri, ModSecurity, Envoy, Varnish). |
| `mozilla/http-observatory` | Cookie flags, HSTS, COOP/COEP/CORP, Referrer-Policy, `Cache-Control` leak checks | Pure static grading + actionable `findings::Finding` emission (not vague letter grades, specific exploitable gaps like authenticated JSON cached publicly or session cookie missing `HttpOnly` paired with a `geist` XSS finding!). |

---

## 2. Modules & Static vs. Active Split

| Module | 100% Static (Default) | Opt-In Active (`ReconMode::Full` + `Scope`) |
|---|---|---|
| `csp.rs` | Parse CSP3 headers & meta tags; detect `unsafe-inline`, `unsafe-eval`, wildcard `*`, `data:`/`http:` script sources, missing `object-src`/`base-uri`/`frame-ancestors`, known JSONP/Angular/CDN script-gadget bypass hosts, `strict-dynamic` fallbacks. | Detect static/reused CSP nonces across 2 consecutive GETs. |
| `cors.rs` | Flag wildcard `*` + credentials, permissive `Access-Control-Allow-Origin` observed in `traffic`. | Send 5 crafted `Origin` probes (`evil.test`, `null`, `<target>.evil.test`, `evil<target>`, `http://<target>`) checking ACAO + ACAC reflection. |
| `cookies.rs` | Parse `Set-Cookie`: detect session-like cookies missing `HttpOnly`/`Secure`/`SameSite`, invalid `__Host-`/`__Secure-` prefixes, overly broad `Domain=.root.tld`. | — |
| `headers.rs` | Check HSTS (`max-age`, `includeSubDomains`), clickjacking (`X-Frame-Options` / `frame-ancestors`), MIME sniffing (`X-Content-Type-Options`), cross-origin isolation (COOP/COEP/CORP), sensitive `Cache-Control` leaks (`public` / missing `no-store` on authenticated responses), version disclosure banners. | — |
| `auth.rs` | Decode JWTs & `/.well-known/openid-configuration`; flag `alg: none`, `jwk`/`jku`/`x5u`/`kid` path-traversal/SSRF headers, missing `exp`/`aud`/`iss`, unencrypted sensitive PII in payload, OAuth implicit flow (`response_type=token`), missing `state`/PKCE in `pathway` auth URLs, offline check against top weak HMAC secrets (e.g., `secret`, `jwt_secret`). | Fetch `/.well-known/openid-configuration` & JWKS; opt-in `alg: none` / stripped-signature replay test via `traffic`/`WebFetcher`. |
| `takeover.rs` | Match `domain::DnsReport` CNAMEs against curated takeover service patterns (S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, Vercel, Netlify, Ghost, Cargo, Tumblr, Zendesk, ReadTheDocs, Bitbucket, Pantheon, etc.). | Verify unclaimed HTTP error body fingerprint on candidate dangling CNAMEs. |
| `waf.rs` | Passive header/cookie/server/TLS-issuer WAF & CDN fingerprinting. | Optional 1-request benign probe trigger (`?test=<script>alert(1)</script>`) only when explicitly requested. |

---

## 3. Compound Risk Correlation in `GraphStore`

Because `posture` writes findings into the same `GraphStore` as `geist`, `domain`, and `pathway`, we can compute **compound exploitability** automatically:
- `geist` DOM XSS finding **+** `posture` weak/missing CSP **+** session cookie missing `HttpOnly` = **escalated Critical session-hijack chain**.
- `pathway` authenticated `/api/me` endpoint **+** `posture` reflected CORS with `Access-Control-Allow-Credentials: true` = **confirmed cross-origin data theft path**.
- `domain` `dangling_cname` **+** `posture` verified unclaimed S3/GitHub Pages fingerprint **+** broad `Domain=.acme.com` auth cookie = **cookie-tossing / subdomain takeover chain**.

---

## 4. Pure-Rust Dependencies (MIT / Apache-2.0)

- `findings`, `schema`, `graph`, `domain` (`Scope`, `EgressGovernor`, `DnsReport`, `WebProbeReport`), `base64`, `ring` (HMAC-SHA256 for offline weak-JWT check), `serde`, `serde_json`.
- Zero C deps, zero GPL/MPL deps.

---

## 5. Open Questions for Discussion

1. Should `posture`'s static checks (`csp`, `cookies`, `headers`, `jwt`, `takeover` CNAME matching) run automatically inside `worker` / `domain::probe_web`, or remain a separate explicit analysis stage (`PostureService`)?
2. Should the subdomain takeover and CSP script-gadget lists be embedded as JSON packs (updatable like `packs/` in `geist`) so new services can be added without recompiling Rust?
3. For JWT weak-secret checking, should we stick to a tiny curated list (~500 common dev/framework defaults) offline and leave GPU/heavy cracking strictly out of scope? *(Recommended: yes — keep `core` fast and deterministic.)*
