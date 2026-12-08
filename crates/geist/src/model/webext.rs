//! Browser WebExtension (Chrome / Firefox / Edge / Safari MV2 & MV3) security model.

use crate::env::RuntimeEnv;

use super::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass};

pub const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        env: RuntimeEnv::WebExtension,
        pattern: "chrome.runtime.onMessageExternal / browser.runtime.onMessageExternal",
        description: "External webpage or extension messages into privileged extension context",
    },
    SourceSpec {
        env: RuntimeEnv::WebExtension,
        pattern: "chrome.runtime.onMessage / browser.runtime.onMessage",
        description: "Content-script or internal messages entering background service worker",
    },
];

pub const SINKS: &[SinkSpec] = &[
    SinkSpec {
        env: RuntimeEnv::WebExtension,
        class: VulnClass::ExtensionPrivilegeEscalation,
        pattern: "chrome.scripting.executeScript / chrome.tabs.executeScript",
        description: "Extension code injection into browser tabs",
    },
    SinkSpec {
        env: RuntimeEnv::WebExtension,
        class: VulnClass::ExtensionPrivilegeEscalation,
        pattern: "chrome.tabs.update / chrome.tabs.create / chrome.downloads.download",
        description: "Privileged navigation or download triggered from message data",
    },
    SinkSpec {
        env: RuntimeEnv::WebExtension,
        class: VulnClass::ExtensionPrivilegeEscalation,
        pattern: "chrome.runtime.sendNativeMessage / chrome.cookies.getAll",
        description: "Native messaging bridge or sensitive cookie exfiltration",
    },
];

pub const SANITIZERS: &[SanitizerSpec] = &[SanitizerSpec {
    env: RuntimeEnv::WebExtension,
    class: VulnClass::ExtensionPrivilegeEscalation,
    function_name: "isTrustedExtensionSender",
}];
