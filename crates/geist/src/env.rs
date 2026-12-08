//! JavaScript runtime environment detection combining `crates/signal` with
//! runtime API and project manifest indicators.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use schema::finding::Confidence;
use serde::{Deserialize, Serialize};

/// Target execution runtime for JavaScript/TypeScript code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuntimeEnv {
    Browser,
    Node,
    Bun,
    WebExtension,
    Electron,
    Unknown,
}

impl RuntimeEnv {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Node => "node",
            Self::Bun => "bun",
            Self::WebExtension => "webext",
            Self::Electron => "electron",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for RuntimeEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuntimeEnv {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "browser" | "dom" | "web" => Ok(Self::Browser),
            "node" | "nodejs" => Ok(Self::Node),
            "bun" => Ok(Self::Bun),
            "webext" | "webextension" | "web-extension" | "extension" | "ext" => {
                Ok(Self::WebExtension)
            }
            "electron" => Ok(Self::Electron),
            "unknown" => Ok(Self::Unknown),
            other => Err(format!(
                "unknown runtime '{other}' (expected browser, node, bun, webext, electron, or auto)"
            )),
        }
    }
}

/// Detected runtime environment summary for a source unit or project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvDetection {
    pub primary: RuntimeEnv,
    pub active: Vec<RuntimeEnv>,
    pub indicators: Vec<String>,
    pub confidence: Confidence,
}

/// Detects likely JavaScript runtime(s) using `crates/signal`, source API
/// indicators, and optional project manifest context.
#[must_use]
pub fn detect_source_env(
    path: &Path,
    source: &str,
    package_json_hint: Option<&str>,
    has_manifest_json: bool,
) -> EnvDetection {
    let mut scores: [u32; 5] = [0; 5]; // [Browser, Node, Bun, WebExtension, Electron]
    let mut indicators = BTreeSet::new();

    if has_manifest_json {
        scores[3] += 4;
        indicators.insert("manifest:webextension".to_string());
    }

    if let Some(pkg) = package_json_hint {
        let lower = pkg.to_ascii_lowercase();
        if lower.contains("\"electron\"") {
            scores[4] += 4;
            indicators.insert("package.json:electron".to_string());
        }
        if lower.contains("\"bun\"") || lower.contains("bun-types") || lower.contains("@types/bun")
        {
            scores[2] += 3;
            indicators.insert("package.json:bun".to_string());
        }
        if lower.contains("\"express\"")
            || lower.contains("\"fastify\"")
            || lower.contains("\"koa\"")
            || lower.contains("@types/node")
        {
            scores[1] += 3;
            indicators.insert("package.json:node".to_string());
        }
        if lower.contains("\"react\"")
            || lower.contains("\"vue\"")
            || lower.contains("\"svelte\"")
            || lower.contains("\"next\"")
        {
            scores[0] += 2;
            indicators.insert("package.json:frontend".to_string());
        }
    }

    let sig_report = prism::signal::Report::run(path, source);
    for sig in &sig_report.signals {
        let lower_name = sig.name.to_ascii_lowercase();
        let lower_id = sig.id.to_ascii_lowercase();
        if lower_id.contains("electron") || lower_name.contains("electron") {
            scores[4] += 4;
            indicators.insert(format!("signal:{}", sig.id));
        } else if lower_id.contains("runtime/node") || lower_name.contains("node.js") {
            scores[1] += 3;
            indicators.insert(format!("signal:{}", sig.id));
        } else if lower_id.contains("runtime/bun") || lower_name == "bun" {
            scores[2] += 3;
            indicators.insert(format!("signal:{}", sig.id));
        } else if lower_id.contains("runtime/webext")
            || lower_id.contains("webext")
            || lower_name.contains("extension")
        {
            scores[3] += 3;
            indicators.insert(format!("signal:{}", sig.id));
        } else if lower_id.contains("runtime/browser")
            || lower_name.contains("browser")
            || lower_name.contains("dom")
        {
            scores[0] += 2;
            indicators.insert(format!("signal:{}", sig.id));
        }
    }

    let electron_patterns = [
        "BrowserWindow",
        "contextBridge",
        "exposeInMainWorld",
        "ipcRenderer",
        "ipcMain",
        "shell.openExternal",
        "require(\"electron\")",
        "require('electron')",
        "from \"electron\"",
        "from 'electron'",
    ];
    for pat in electron_patterns {
        if source.contains(pat) {
            scores[4] += 4;
            indicators.insert(format!("api:{pat}"));
        }
    }

    let webext_patterns = [
        "chrome.runtime",
        "browser.runtime",
        "chrome.tabs",
        "browser.tabs",
        "chrome.scripting",
        "chrome.cookies",
        "chrome.storage",
        "onMessageExternal",
        "sendNativeMessage",
    ];
    for pat in webext_patterns {
        if source.contains(pat) {
            scores[3] += 3;
            indicators.insert(format!("api:{pat}"));
        }
    }

    let bun_patterns = [
        "Bun.serve",
        "Bun.spawn",
        "Bun.spawnSync",
        "Bun.file",
        "Bun.write",
        "Bun.$",
        "bun:sqlite",
        "bun:ffi",
    ];
    for pat in bun_patterns {
        if source.contains(pat) {
            scores[2] += 4;
            indicators.insert(format!("api:{pat}"));
        }
    }

    let node_patterns = [
        "child_process",
        "node:child_process",
        "node:fs",
        "fs/promises",
        "process.argv",
        "process.env",
        "require(\"express\")",
        "require('express')",
        "from \"express\"",
        "from 'express'",
        "from \"fastify\"",
        "from 'fastify'",
        "createServer",
        "vm.runInNewContext",
    ];
    for pat in node_patterns {
        if source.contains(pat) {
            scores[1] += 3;
            indicators.insert(format!("api:{pat}"));
        }
    }

    let browser_patterns = [
        "window.location",
        "document.location",
        "location.search",
        "location.hash",
        "document.write",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "dangerouslySetInnerHTML",
        "createContextualFragment",
        "trustedTypes",
        "addEventListener(\"message\"",
        "addEventListener('message'",
        "postMessage(",
        "localStorage",
        "sessionStorage",
    ];
    for pat in browser_patterns {
        if source.contains(pat) {
            scores[0] += 2;
            indicators.insert(format!("api:{pat}"));
        }
    }

    let envs = [
        (RuntimeEnv::Electron, scores[4]),
        (RuntimeEnv::WebExtension, scores[3]),
        (RuntimeEnv::Bun, scores[2]),
        (RuntimeEnv::Node, scores[1]),
        (RuntimeEnv::Browser, scores[0]),
    ];

    let mut active: Vec<RuntimeEnv> = envs
        .iter()
        .filter(|(_, score)| *score > 0)
        .map(|(env, _)| *env)
        .collect();

    let best = envs.iter().copied().max_by_key(|(_, score)| *score);
    let (primary, top_score) = match best {
        Some((env, score)) if score > 0 => (env, score),
        _ => (RuntimeEnv::Unknown, 0),
    };

    if active.is_empty() {
        active.push(RuntimeEnv::Unknown);
    }

    let confidence = if top_score >= 6 {
        Confidence::High
    } else if top_score >= 2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };

    EnvDetection {
        primary,
        active,
        indicators: indicators.into_iter().collect(),
        confidence,
    }
}
