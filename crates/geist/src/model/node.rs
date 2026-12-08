//! Node.js server-side JavaScript/TypeScript security model.

use crate::env::RuntimeEnv;

use super::{SanitizerSpec, SinkSpec, SourceSpec, VulnClass};

pub const SOURCES: &[SourceSpec] = &[
    SourceSpec {
        env: RuntimeEnv::Node,
        pattern: "req.query / req.params / req.body / req.headers / req.url",
        description: "HTTP request fields (Express/Fastify/Koa/http)",
    },
    SourceSpec {
        env: RuntimeEnv::Node,
        pattern: "process.argv",
        description: "Command-line arguments passed to Node.js process",
    },
];

pub const SINKS: &[SinkSpec] = &[
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::CommandInjection,
        pattern: "child_process.{exec,execSync,execFile,spawn}(..., { shell: true })",
        description: "OS command execution sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::CodeInjection,
        pattern: "eval / Function / vm.runInNewContext / vm.runInThisContext",
        description: "Dynamic code execution in Node/VM",
    },
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::PathTraversal,
        pattern: "fs.{readFile,readFileSync,writeFile,writeFileSync,createReadStream}",
        description: "Filesystem read/write path sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::SqlInjection,
        pattern: "db.query / pool.query / sequelize.query / knex.raw",
        description: "Raw SQL query execution without parameterization",
    },
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::Ssrf,
        pattern: "fetch / axios / http.request / https.get",
        description: "Outbound HTTP request URL sinks",
    },
    SinkSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::PrototypePollution,
        pattern: "obj[taintedKey] = val / deepMerge / Object.assign",
        description: "Dynamic prototype-polluting property mutation",
    },
];

pub const SANITIZERS: &[SanitizerSpec] = &[
    SanitizerSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::PathTraversal,
        function_name: "basename",
    },
    SanitizerSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::CommandInjection,
        function_name: "shellEscape",
    },
    SanitizerSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::SqlInjection,
        function_name: "escape",
    },
    SanitizerSpec {
        env: RuntimeEnv::Node,
        class: VulnClass::Ssrf,
        function_name: "validateOutboundUrl",
    },
];
