use crate::env::RuntimeEnv;
use crate::model::VulnClass;

use super::{has_class, scan_js};

#[test]
fn node_express_command_injection_with_aliased_exec() {
    let code = r#"
        import express from "express";
        import { exec as runCmd } from "node:child_process";
        const app = express();
        app.get("/ping", (req, res) => {
            const host = req.query.host;
            runCmd("ping -c 1 " + host);
        });
    "#;
    let report = scan_js("server/routes.js", code);
    assert_eq!(report.detected_env, RuntimeEnv::Node);
    assert!(has_class(&report, VulnClass::CommandInjection));
}

#[test]
fn node_path_traversal_detected_and_guards_suppressed() {
    let bad = r#"
        import express from "express";
        import fs from "node:fs";
        const app = express();
        app.get("/file", (req, res) => {
            const target = req.query.file;
            res.send(fs.readFileSync("/srv/data/" + target, "utf8"));
        });
    "#;
    assert!(has_class(
        &scan_js("server/fs_bad.js", bad),
        VulnClass::PathTraversal
    ));

    let safe = r#"
        import express from "express";
        import fs from "node:fs";
        import path from "node:path";
        const app = express();
        app.get("/file", (req, res) => {
            const name = path.basename(req.query.file);
            fs.readFileSync(name, "utf8");
            const safePath = path.resolve("/srv/data", req.query.file);
            if (!safePath.startsWith("/srv/data/")) return res.status(403).end();
            res.send(fs.readFileSync(safePath, "utf8"));
        });
    "#;
    assert!(!has_class(
        &scan_js("server/fs_safe.js", safe),
        VulnClass::PathTraversal
    ));
}

#[test]
fn node_sql_injection_vs_parameterized_and_ssrf_and_proto() {
    let code = r#"
        import express from "express";
        const app = express();
        app.post("/user", async (req, res) => {
            const id = req.body.id;
            await db.query(`SELECT * FROM users WHERE id = ${id}`);
            const webhook = req.body.callbackUrl;
            await fetch(webhook);
            const target = {};
            const key = req.body.field;
            target[key] = req.body.val;
        });
    "#;
    let report = scan_js("server/api.js", code);
    assert!(has_class(&report, VulnClass::SqlInjection));
    assert!(has_class(&report, VulnClass::Ssrf));
    assert!(has_class(&report, VulnClass::PrototypePollution));

    let safe_sql = r#"
        import express from "express";
        const app = express();
        app.post("/user", async (req, res) => {
            const id = req.body.id;
            await db.query("SELECT * FROM users WHERE id = ?", [id]);
        });
    "#;
    assert!(!has_class(
        &scan_js("server/safe_sql.js", safe_sql),
        VulnClass::SqlInjection
    ));
}

#[test]
fn bun_serve_shell_spawn_and_sqlite_parameterized() {
    let vuln_bun = r#"
        import { Database } from "bun:sqlite";
        const db = new Database("app.sqlite");
        Bun.serve({
            async fetch(req) {
                const url = new URL(req.url);
                const cmd = url.searchParams.get("cmd");
                await Bun.$`echo ${cmd}`;
                Bun.spawn(["sh", "-c", cmd]);
                db.exec(`DELETE FROM items WHERE name = '${cmd}'`);
                return new Response("ok");
            }
        });
    "#;
    let rep = scan_js("bun/server.ts", vuln_bun);
    assert_eq!(rep.detected_env, RuntimeEnv::Bun);
    assert!(has_class(&rep, VulnClass::CommandInjection));
    assert!(has_class(&rep, VulnClass::SqlInjection));

    let safe_bun = r#"
        import { Database } from "bun:sqlite";
        const db = new Database("app.sqlite");
        Bun.serve({
            async fetch(req) {
                const url = new URL(req.url);
                const file = url.searchParams.get("file");
                Bun.spawn(["ls", "-la", file]);
                db.query("SELECT * FROM items WHERE name = ?").get(file);
                return new Response("ok");
            }
        });
    "#;
    let safe_rep = scan_js("bun/safe_server.ts", safe_bun);
    assert!(!has_class(&safe_rep, VulnClass::CommandInjection));
    assert!(!has_class(&safe_rep, VulnClass::SqlInjection));
}

#[test]
fn node_path_missing_slash_decode_after_check_recursive_merge_and_ssr_leak() {
    // 1. Missing trailing slash in startsWith("/srv/data")
    let path_bad = r#"
        import express from "express";
        import fs from "node:fs";
        import path from "node:path";
        const app = express();
        app.get("/dl", (req, res) => {
            const resolved = path.resolve("/srv/data", req.query.f);
            if (!resolved.startsWith("/srv/data")) return res.status(403).end();
            res.send(fs.readFileSync(resolved, "utf8"));
        });
    "#;
    assert!(has_class(
        &scan_js("server/path_bad_slash.js", path_bad),
        VulnClass::PathTraversal
    ));

    // 2. Recursive for..in merge prototype pollution vs __proto__ guard
    let merge_bad = r#"
        function deepMerge(dst, src) {
            for (const key in src) {
                dst[key] = src[key];
            }
            return dst;
        }
    "#;
    assert!(has_class(
        &scan_js("server/merge_bad.js", merge_bad),
        VulnClass::PrototypePollution
    ));

    let merge_safe = r#"
        function deepMergeSafe(dst, src) {
            for (const key in src) {
                if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
                dst[key] = src[key];
            }
            return dst;
        }
    "#;
    assert!(!has_class(
        &scan_js("server/merge_safe.js", merge_safe),
        VulnClass::PrototypePollution
    ));

    // 3. SSR shared module state mutation inside request handler
    let ssr_bad = r#"
        import express from "express";
        let currentSessionToken = "";
        const app = express();
        app.get("/ssr", (req, res) => {
            currentSessionToken = req.headers.authorization;
            res.send("rendered");
        });
    "#;
    assert!(has_class(
        &scan_js("server/ssr_bad.js", ssr_bad),
        VulnClass::SsrStateLeak
    ));
}
