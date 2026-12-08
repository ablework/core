use crate::env::RuntimeEnv;
use crate::model::VulnClass;

use super::{has_class, scan_js};

#[test]
fn browser_dom_xss_location_search_to_innerhtml() {
    let code = r#"
        const params = new URLSearchParams(window.location.search);
        const name = params.get("name");
        const box = document.getElementById("greeting");
        box.innerHTML = "Hello " + name;
    "#;
    let report = scan_js("client/app.js", code);
    assert_eq!(report.detected_env, RuntimeEnv::Browser);
    assert!(has_class(&report, VulnClass::DomXss));
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == VulnClass::DomXss.id())
        .unwrap();
    assert_eq!(finding.taxonomy.cwe_id, "CWE-79");
    assert!(finding.trace.len() >= 2);
}

#[test]
fn browser_react_dangerously_set_inner_html() {
    let code = r#"
        export function Banner() {
            const raw = window.location.hash;
            return <div dangerouslySetInnerHTML={{ __html: raw }} />;
        }
    "#;
    let report = scan_js("client/Banner.tsx", code);
    assert!(has_class(&report, VulnClass::DomXss));
}

#[test]
fn browser_dompurify_sanitize_and_textcontent_suppressed() {
    let code = r#"
        import DOMPurify from "dompurify";
        const q = new URLSearchParams(location.search).get("q");
        document.getElementById("a").innerHTML = DOMPurify.sanitize(q);
        document.getElementById("b").textContent = q;
    "#;
    let report = scan_js("client/safe.js", code);
    assert!(!has_class(&report, VulnClass::DomXss));
}

#[test]
fn browser_postmessage_origin_checked_vs_unchecked() {
    let unsafe_code = r#"
        window.addEventListener("message", (event) => {
            document.getElementById("out").innerHTML = event.data;
        });
    "#;
    let unsafe_rep = scan_js("client/msg_bad.js", unsafe_code);
    assert!(has_class(&unsafe_rep, VulnClass::PostMessageOrigin));
    assert!(has_class(&unsafe_rep, VulnClass::DomXss));

    let weak_code = r#"
        window.addEventListener("message", (event) => {
            if (event.origin.includes("trusted")) {
                document.getElementById("out").textContent = event.data;
            }
        });
    "#;
    let weak_rep = scan_js("client/msg_weak.js", weak_code);
    assert!(has_class(&weak_rep, VulnClass::PostMessageOrigin));

    let safe_code = r#"
        window.addEventListener("message", (event) => {
            if (event.origin !== "https://trusted.example") return;
            document.getElementById("out").textContent = event.data;
        });
    "#;
    let safe_rep = scan_js("client/msg_ok.js", safe_code);
    assert!(!has_class(&safe_rep, VulnClass::PostMessageOrigin));
    assert!(!has_class(&safe_rep, VulnClass::DomXss));
}

#[test]
fn browser_open_redirect_and_sensitive_storage() {
    let code = r#"
        const nextUrl = new URLSearchParams(location.search).get("next");
        if (nextUrl) {
            window.location.href = nextUrl;
        }
        const authToken = location.hash;
        localStorage.setItem("sessionToken", authToken);
    "#;
    let report = scan_js("client/redirect.js", code);
    assert!(has_class(&report, VulnClass::OpenRedirect));
    assert!(has_class(&report, VulnClass::SensitiveStorageLeak));
}

#[test]
fn browser_guard_bypasses_and_strict_checks() {
    // 1. postMessage .startsWith / .endsWith / unanchored regex / "null" origin bypasses
    for snippet in [
        r#"window.addEventListener("message", (e) => { if (e.origin.startsWith("https://trusted.com")) el.textContent = e.data; });"#,
        r#"window.addEventListener("message", (e) => { if (e.origin.endsWith("trusted.com")) el.textContent = e.data; });"#,
        r#"window.addEventListener("message", (e) => { if (/https:\/\/trusted.com/.test(e.origin)) el.textContent = e.data; });"#,
        r#"window.addEventListener("message", (e) => { if (e.origin === "null") el.textContent = e.data; });"#,
    ] {
        let rep = scan_js("client/pm_bypass.js", snippet);
        assert!(
            has_class(&rep, VulnClass::PostMessageOrigin),
            "missed bypass in: {snippet}"
        );
    }

    // Strict anchored regex without unescaped dot is accepted
    let strict_re = r#"
        window.addEventListener("message", (e) => {
            if (!/^https:\/\/trusted\.com$/.test(e.origin)) return;
            el.textContent = e.data;
        });
    "#;
    assert!(!has_class(
        &scan_js("client/pm_strict_re.js", strict_re),
        VulnClass::PostMessageOrigin
    ));

    // 2. Redirect startsWith("/") missing "//" vs safe !startsWith("//")
    let redir_bad = r#"
        const next = new URLSearchParams(location.search).get("next");
        if (next.startsWith("/")) { location.href = next; }
    "#;
    assert!(has_class(
        &scan_js("client/redir_bad.js", redir_bad),
        VulnClass::OpenRedirect
    ));

    let redir_safe = r#"
        const next = new URLSearchParams(location.search).get("next");
        if (next.startsWith("/") && !next.startsWith("//")) { location.href = next; }
    "#;
    assert!(!has_class(
        &scan_js("client/redir_safe.js", redir_safe),
        VulnClass::OpenRedirect
    ));
}

#[test]
fn browser_cspt_dom_clobbering_trusted_types_and_post_sanitize_concat() {
    // CSPT unsafe vs encodeURIComponent safe
    let cspt_bad = r#"
        const id = new URLSearchParams(location.search).get("id");
        fetch(`/api/v1/users/${id}/profile`, { method: "POST" });
    "#;
    assert!(has_class(
        &scan_js("client/cspt_bad.js", cspt_bad),
        VulnClass::ClientSidePathTraversal
    ));

    let cspt_safe = r#"
        const id = encodeURIComponent(new URLSearchParams(location.search).get("id"));
        fetch(`/api/v1/users/${id}/profile`, { method: "POST" });
    "#;
    assert!(!has_class(
        &scan_js("client/cspt_safe.js", cspt_safe),
        VulnClass::ClientSidePathTraversal
    ));

    // DOM Clobbering
    let clobber_bad = r#"
        const cfg = window.APP_CONFIG || {};
        const s = document.createElement("script");
        s.src = cfg.baseUrl + "/bundle.js";
    "#;
    assert!(has_class(
        &scan_js("client/clobber.js", clobber_bad),
        VulnClass::DomClobbering
    ));

    // Unsafe pass-through Trusted Types vs sanitized policy
    let tt_bad = r#"
        trustedTypes.createPolicy("default", {
            createHTML: (s) => s
        });
    "#;
    assert!(has_class(
        &scan_js("client/tt_bad.js", tt_bad),
        VulnClass::UnsafeTrustedTypes
    ));

    let tt_safe = r#"
        import DOMPurify from "dompurify";
        trustedTypes.createPolicy("default", {
            createHTML: (s) => DOMPurify.sanitize(s, { RETURN_TRUSTED_TYPE: true })
        });
    "#;
    assert!(!has_class(
        &scan_js("client/tt_safe.js", tt_safe),
        VulnClass::UnsafeTrustedTypes
    ));

    // Post-sanitization concatenation with tainted input
    let concat_bad = r#"
        import DOMPurify from "dompurify";
        const a = new URLSearchParams(location.search).get("a");
        const b = new URLSearchParams(location.search).get("b");
        document.getElementById("out").innerHTML = DOMPurify.sanitize(a) + b;
    "#;
    assert!(has_class(
        &scan_js("client/concat_bad.js", concat_bad),
        VulnClass::DomXss
    ));
}
