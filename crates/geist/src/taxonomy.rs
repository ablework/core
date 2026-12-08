//! Vulnerability classification mapped to CWE, Bugcrowd VRT, and HackerOne
//! weakness taxonomy with defensive remediation guidance.

use serde::{Deserialize, Serialize};

use crate::model::VulnClass;

/// Standardized disclosure taxonomy for a vulnerability finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageTaxonomy {
    pub cwe_id: String,
    pub cwe_name: String,
    pub bugcrowd_vrt: String,
    pub hackerone_weakness: String,
    pub impact: String,
    pub remediation: String,
}

impl TriageTaxonomy {
    /// Returns disclosure taxonomy for a native `geist` vulnerability class.
    #[must_use]
    pub fn for_class(class: VulnClass) -> Self {
        match class {
            VulnClass::DomXss => Self::new(
                "CWE-79",
                "Improper Neutralization of Input During Web Page Generation",
                "Cross-Site Scripting (XSS) > DOM-Based",
                "Cross-site Scripting (XSS) - DOM",
                "Untrusted input reaches a DOM or HTML execution sink, allowing arbitrary script execution in the victim origin.",
                "Use safe text sinks (`textContent`, `innerText`) or sanitize HTML with a strict allowlist (such as DOMPurify) before DOM insertion.",
            ),
            VulnClass::PostMessageOrigin => Self::new(
                "CWE-346",
                "Origin Validation Error",
                "Cross-Site Messaging > Missing Origin Check",
                "Origin Validation Error",
                "A window `message` handler processes cross-window data without verifying `event.origin` against an exact trusted origin allowlist.",
                "Validate `event.origin` against an explicit exact-match allowlist at the top of the `message` listener before accessing `event.data`.",
            ),
            VulnClass::OpenRedirect => Self::new(
                "CWE-601",
                "URL Redirection to Untrusted Site",
                "Open Redirect > GET-Based",
                "Open Redirect",
                "User-controlled input controls navigation or URL assignment, permitting phishing redirects or `javascript:` URI execution.",
                "Restrict redirect targets to relative paths or validate parsed URL origins (`new URL(input, base)`) against a strict host allowlist and HTTPS scheme.",
            ),
            VulnClass::CommandInjection => Self::new(
                "CWE-78",
                "Improper Neutralization of Special Elements used in an OS Command",
                "Server Security Misconfiguration / Command Injection > OS Command Injection",
                "Command Injection - Generic",
                "Untrusted input flows into a shell or subprocess API, permitting arbitrary operating system command execution.",
                "Avoid shell invocation (`exec`, `execSync`, `shell: true`, interpolated `Bun.$`) and pass a constant executable path with an array of validated arguments.",
            ),
            VulnClass::CodeInjection => Self::new(
                "CWE-94",
                "Improper Control of Generation of Code",
                "Server-Side Injection > Remote Code Execution (RCE)",
                "Code Injection",
                "Untrusted data is evaluated as executable JavaScript code (`eval`, `Function`, `vm`, or extension script injection), leading to arbitrary code execution.",
                "Never pass user or message data to dynamic code evaluation (`eval`, `new Function`, string `setTimeout`/`setInterval`, or `vm.runIn*`). Replace with declarative dispatch or JSON parsing.",
            ),
            VulnClass::SqlInjection => Self::new(
                "CWE-89",
                "Improper Neutralization of Special Elements used in an SQL Command",
                "Server-Side Injection > SQL Injection",
                "SQL Injection",
                "Untrusted input is interpolated or concatenated directly into a database query string, allowing unauthorized data read/write or schema tampering.",
                "Use parameterized prepared statements with bound placeholders (`?`, `$1`) instead of template interpolation or string concatenation.",
            ),
            VulnClass::PathTraversal => Self::new(
                "CWE-22",
                "Improper Limitation of a Pathname to a Restricted Directory",
                "Server-Side Injection > Local File Inclusion / Path Traversal",
                "Path Traversal",
                "User-controlled input constructs a filesystem path without canonical containment verification, enabling arbitrary file read or overwrite.",
                "Normalize paths with `path.basename` or `path.resolve(baseDir, input)` and verify that the resolved path starts with the intended base directory plus separator.",
            ),
            VulnClass::Ssrf => Self::new(
                "CWE-918",
                "Server-Side Request Forgery (SSRF)",
                "Server-Side Injection > Server-Side Request Forgery (SSRF)",
                "Server-Side Request Forgery (SSRF)",
                "Untrusted input controls the destination URL of a server-side HTTP request, exposing internal services or cloud metadata endpoints.",
                "Validate target URLs via `new URL(...)`, require `https:` scheme, enforce an exact host allowlist, and block loopback/private/link-local IP ranges.",
            ),
            VulnClass::PrototypePollution => Self::new(
                "CWE-1321",
                "Improperly Controlled Modification of Object Prototype Attributes",
                "Server-Side Injection > Prototype Pollution",
                "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
                "Untrusted property keys or recursive object merges can mutate `Object.prototype`, altering application control flow or security checks.",
                "Reject `__proto__`, `constructor`, and `prototype` keys, prefer `Object.create(null)` or `Map` for untrusted key lookups, and use `Object.hasOwn`.",
            ),
            VulnClass::ExtensionPrivilegeEscalation => Self::new(
                "CWE-284",
                "Improper Access Control",
                "Broken Access Control > Privilege Escalation",
                "Improper Access Control - Generic",
                "An extension background/service-worker message listener trusts external or content-script senders without verifying `sender.id` or `sender.origin` before calling privileged browser APIs.",
                "Restrict `externally_connectable`, authenticate `sender.id` and exact `sender.origin` inside `onMessageExternal`/`onMessage`, and avoid passing untrusted inputs to `scripting.executeScript`, `tabs.update`, or `sendNativeMessage`.",
            ),
            VulnClass::SensitiveStorageLeak => Self::new(
                "CWE-922",
                "Insecure Storage of Sensitive Information",
                "Sensitive Data Exposure > Cleartext Storage",
                "Cleartext Storage of Sensitive Information",
                "Sensitive tokens, credentials, or cookies flow into unencrypted web storage (`localStorage`/`sessionStorage`) or unauthenticated external extension sinks.",
                "Store session credentials in `HttpOnly; Secure; SameSite` cookies on the server or ephemeral in-memory state instead of web storage.",
            ),
            VulnClass::ClientSidePathTraversal => Self::new(
                "CWE-22",
                "Improper Limitation of a Pathname to a Restricted Directory",
                "Cross-Site Request Forgery (CSRF) / Client-Side Path Traversal",
                "Path Traversal",
                "User-controlled URL/router input is interpolated into a client-side `fetch`/API path, enabling traversal (`../`) to unintended authenticated endpoints and bypassing SameSite protections.",
                "URL-encode path parameters with `encodeURIComponent(...)` and validate IDs against a strict non-separator allowlist (e.g. `^[a-zA-Z0-9_-]+$`).",
            ),
            VulnClass::DomClobbering => Self::new(
                "CWE-79",
                "Improper Neutralization of Input During Web Page Generation",
                "Cross-Site Scripting (XSS) > DOM-Based > DOM Clobbering",
                "DOM Clobbering",
                "Script logic reads unvalidated global DOM properties (`window.X` / `document.X`) that can be shadowed by HTML elements carrying `id` or `name` attributes.",
                "Verify expected runtime types with strict `typeof`/`instanceof` checks and isolate configuration inside `Object.create(null)` or module-scoped state.",
            ),
            VulnClass::UnsafeTrustedTypes => Self::new(
                "CWE-79",
                "Improper Neutralization of Input During Web Page Generation",
                "Application Misconfiguration > Unsafe Trusted Types Policy",
                "Cross-site Scripting (XSS) - DOM",
                "A Trusted Types policy acts as an unconstrained pass-through (`s => s`), neutralizing browser Trusted Types CSP enforcement against DOM XSS.",
                "Perform strict sanitization (e.g. `DOMPurify.sanitize(s, { RETURN_TRUSTED_TYPE: true })`) inside `createHTML` and avoid generic `default` pass-through policies.",
            ),
            VulnClass::ElectronSecurity => Self::new(
                "CWE-94",
                "Improper Control of Generation of Code",
                "Desktop Security Misconfiguration / Electron Bridge Escalation -> RCE",
                "Code Injection",
                "Weak Electron `BrowserWindow` isolation (`nodeIntegration`/`contextIsolation: false`), exposed raw `ipcRenderer` APIs, or unvalidated `shell.openExternal` URLs let renderer compromise escalate to host code execution.",
                "Enable `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, expose narrow action-only wrappers in `contextBridge`, and restrict `shell.openExternal` strictly to `https:`/`http:` URLs.",
            ),
            VulnClass::SsrStateLeak => Self::new(
                "CWE-362",
                "Concurrent Execution using Shared Resource with Improper Synchronization",
                "Sensitive Data Exposure > Cross-Request SSR State Leakage",
                "Information Disclosure",
                "Request-derived data or credentials are stored in module-level mutable state on the server, leaking across concurrent Server-Side Rendering or API requests.",
                "Scope request context, auth tokens, and DI containers strictly per request (e.g. request parameters or `AsyncLocalStorage`) instead of module-level `let`/`var` bindings.",
            ),
        }
    }

    /// Maps a baseline `crates/rules` / `crates/engine` rule ID to disclosure taxonomy.
    #[must_use]
    pub fn from_rule_id(rule_id: &str) -> Self {
        match rule_id {
            "sec/code-injection" | "sec/no-eval" | "sec/no-implied-eval" | "sec/no-new-func" => {
                Self::for_class(VulnClass::CodeInjection)
            }
            "sec/command-injection" | "sec/no-child-process" => {
                Self::for_class(VulnClass::CommandInjection)
            }
            "sec/sql-injection" => Self::for_class(VulnClass::SqlInjection),
            "sec/path-traversal" => Self::for_class(VulnClass::PathTraversal),
            "sec/ssrf" => Self::for_class(VulnClass::Ssrf),
            "sec/prototype-pollution" => Self::for_class(VulnClass::PrototypePollution),
            "sec/dom-xss" | "sec/no-innerhtml" | "sec/dangerously-set-innerhtml" => {
                Self::for_class(VulnClass::DomXss)
            }
            "sec/open-redirect" => Self::for_class(VulnClass::OpenRedirect),
            "sec/postmessage-origin" => Self::for_class(VulnClass::PostMessageOrigin),
            "sec/hardcoded-secret" | "secrets/generic" => Self::new(
                "CWE-798",
                "Use of Hard-coded Credentials",
                "Sensitive Data Exposure > Hardcoded Secrets",
                "Use of Hard-coded Credentials",
                "Hardcoded API keys, tokens, or credentials embedded in client or server JavaScript can be extracted by any consumer.",
                "Move secrets out of source code into server-side environment variables or a secret manager, and rotate exposed credentials.",
            ),
            "sec/weak-crypto" | "crypto/weak-hash" | "crypto/insecure-random" => Self::new(
                "CWE-327",
                "Use of a Broken or Risky Cryptographic Algorithm",
                "Cryptographic Issues > Weak Hash / PRNG",
                "Use of a Broken or Risky Cryptographic Algorithm",
                "Using deprecated hashes or predictable PRNGs (`Math.random`) for security tokens weakens confidentiality or integrity.",
                "Use CSPRNG APIs (`crypto.getRandomValues`, `crypto.randomBytes`) and modern primitives (SHA-256+, AES-GCM, Ed25519).",
            ),
            _ => Self::new(
                "CWE-693",
                "Protection Mechanism Failure",
                "Application Misconfiguration > Security Hardening",
                "Security Misconfiguration",
                "Static analysis flagged a potentially unsafe construct in JavaScript/TypeScript source code.",
                "Review the flagged expression and enforce explicit input validation or safer standard library alternatives.",
            ),
        }
    }

    fn new(
        cwe_id: &str,
        cwe_name: &str,
        bugcrowd_vrt: &str,
        hackerone_weakness: &str,
        impact: &str,
        remediation: &str,
    ) -> Self {
        Self {
            cwe_id: cwe_id.to_string(),
            cwe_name: cwe_name.to_string(),
            bugcrowd_vrt: bugcrowd_vrt.to_string(),
            hackerone_weakness: hackerone_weakness.to_string(),
            impact: impact.to_string(),
            remediation: remediation.to_string(),
        }
    }
}
