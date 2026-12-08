use std::fs;

use crate::env::RuntimeEnv;
use crate::model::VulnClass;
use crate::orchestrator::{ScanOptions, scan_target};

use super::{has_class, scan_js, temp_workspace};

#[test]
fn electron_browserwindow_contextbridge_and_ipc_open_external() {
    let insecure_main = r#"
        import { app, BrowserWindow, ipcMain, shell } from "electron";
        const win = new BrowserWindow({
            webPreferences: {
                nodeIntegration: true,
                contextIsolation: false
            }
        });
        ipcMain.handle("open-url", async (_event, targetUrl) => {
            await shell.openExternal(targetUrl);
        });
    "#;
    let rep = scan_js("electron/main.js", insecure_main);
    assert_eq!(rep.detected_env, RuntimeEnv::Electron);
    assert!(has_class(&rep, VulnClass::ElectronSecurity));

    let preload_bad = r#"
        import { contextBridge, ipcRenderer } from "electron";
        contextBridge.exposeInMainWorld("api", {
            send: ipcRenderer.send,
            onMsg: (cb) => ipcRenderer.on("evt", cb)
        });
    "#;
    assert!(has_class(
        &scan_js("electron/preload.js", preload_bad),
        VulnClass::ElectronSecurity
    ));

    let hardened = r#"
        import { BrowserWindow, contextBridge, ipcMain, ipcRenderer, shell } from "electron";
        const win = new BrowserWindow({
            webPreferences: {
                nodeIntegration: false,
                contextIsolation: true,
                sandbox: true
            }
        });
        contextBridge.exposeInMainWorld("api", {
            ping: () => ipcRenderer.invoke("ping")
        });
        ipcMain.handle("open-safe", async (_event, raw) => {
            const u = new URL(raw);
            if (u.protocol !== "https:") return;
            await shell.openExternal(u.href);
        });
    "#;
    assert!(!has_class(
        &scan_js("electron/safe.js", hardened),
        VulnClass::ElectronSecurity
    ));
}

#[test]
fn cross_file_express_route_to_db_helper_sqli() {
    let dir = temp_workspace("crossfile");
    fs::write(
        dir.join("db.js"),
        r#"
        export async function findUser(db, username) {
            return db.query(`SELECT * FROM users WHERE username = '${username}'`);
        }
    "#,
    )
    .unwrap();
    fs::write(
        dir.join("routes.js"),
        r#"
        import express from "express";
        import { findUser } from "./db";
        const app = express();
        app.get("/user", async (req, res) => {
            const name = req.query.name;
            res.json(await findUser(req.app.db, name));
        });
    "#,
    )
    .unwrap();

    let rep = scan_target(&dir, &ScanOptions::default()).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(has_class(&rep, VulnClass::SqlInjection));
    assert!(
        rep.findings
            .iter()
            .any(|f| f.message.contains("Cross-file"))
    );
}

#[test]
fn mv3_extension_confused_deputy_content_to_background() {
    let dir = temp_workspace("mv3_deputy");
    fs::write(
        dir.join("manifest.json"),
        r#"{
            "manifest_version": 3,
            "name": "Confused Deputy Demo",
            "version": "1.0.0",
            "background": { "service_worker": "bg.js" },
            "content_scripts": [{
                "matches": ["https://*/*"],
                "js": ["content.js"]
            }],
            "permissions": ["tabs"]
        }"#,
    )
    .unwrap();
    fs::write(
        dir.join("content.js"),
        r#"
        window.addEventListener("message", (event) => {
            chrome.runtime.sendMessage({ action: "open", url: event.data.url });
        });
    "#,
    )
    .unwrap();
    fs::write(
        dir.join("bg.js"),
        r#"
        chrome.runtime.onMessage.addListener((msg, sender) => {
            if (sender.id !== chrome.runtime.id) return;
            chrome.tabs.update({ url: msg.url });
        });
    "#,
    )
    .unwrap();

    let rep = scan_target(&dir, &ScanOptions::default()).unwrap();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.message.contains("confused-deputy"))
    );
}
