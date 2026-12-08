//! Electron desktop security model (`BrowserWindow`, `contextBridge`, `ipcMain`, `shell.openExternal`).

use crate::env::RuntimeEnv;

use super::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass};

pub const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        env: RuntimeEnv::Electron,
        pattern: "ipcMain.handle(channel, (event, ...args)) / ipcMain.on",
        description: "IPC payloads sent from renderer process to main process",
    },
    SourceSpec {
        env: RuntimeEnv::Electron,
        pattern: "BrowserWindow({ webPreferences }) / contextBridge.exposeInMainWorld",
        description: "Renderer isolation boundaries and preload API surface",
    },
];

pub const SINKS: &[SinkSpec] = &[
    SinkSpec {
        env: RuntimeEnv::Electron,
        class: VulnClass::ElectronSecurity,
        pattern: "new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false, sandbox: false, webSecurity: false } })",
        description: "Weakened Chromium sandbox or enabled Node integration in renderer",
    },
    SinkSpec {
        env: RuntimeEnv::Electron,
        class: VulnClass::ElectronSecurity,
        pattern: "contextBridge.exposeInMainWorld(..., { send: ipcRenderer.send / invoke: ipcRenderer.invoke })",
        description: "Exposing unconstrained `ipcRenderer` or `IpcRendererEvent` to untrusted renderer code",
    },
    SinkSpec {
        env: RuntimeEnv::Electron,
        class: VulnClass::ElectronSecurity,
        pattern: "shell.openExternal(unvalidatedUrl) / ipcMain -> child_process / fs",
        description: "OS protocol handler abuse (`file://`, `ms-msdt:`) or main-process code/file escalation",
    },
];

pub const SANITIZERS: &[SanitizerSpec] = &[SanitizerSpec {
    env: RuntimeEnv::Electron,
    class: VulnClass::ElectronSecurity,
    function_name: "validateExternalUrl",
}];
