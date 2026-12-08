//! Bun runtime security model (`Bun.serve`, `Bun.spawn`, `Bun.$`, `bun:sqlite`, `Bun.file`).

use crate::env::RuntimeEnv;

use super::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass};

pub const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        env: RuntimeEnv::Bun,
        pattern: "Bun.serve({ fetch(req) }) -> req.url / req.json() / req.text()",
        description: "Bun HTTP server request payload and URL",
    },
    SourceSpec {
        env: RuntimeEnv::Bun,
        pattern: "Bun.argv",
        description: "Command-line arguments in Bun runtime",
    },
];

pub const SINKS: &[SinkSpec] = &[
    SinkSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::CommandInjection,
        pattern: "Bun.spawn / Bun.spawnSync / Bun.$`...`",
        description: "Bun subprocess and tagged-template shell execution",
    },
    SinkSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::PathTraversal,
        pattern: "Bun.file / Bun.write",
        description: "Bun filesystem read/write sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::SqlInjection,
        pattern: "db.query / db.exec / db.run (bun:sqlite)",
        description: "Bun SQLite raw SQL execution",
    },
    SinkSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::Ssrf,
        pattern: "fetch(taintedUrl)",
        description: "Outbound fetch in Bun server handlers",
    },
];

pub const SANITIZERS: &[SanitizerSpec] = &[
    SanitizerSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::PathTraversal,
        function_name: "basename",
    },
    SanitizerSpec {
        env: RuntimeEnv::Bun,
        class: VulnClass::SqlInjection,
        function_name: "prepare",
    },
];
