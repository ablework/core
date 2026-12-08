//! Bundler, framework, runtime, and library fingerprints.
//!
//! Owner: technology fingerprint workstream. Add markers here and unit tests in
//! this file. Use stable ids: `bundler.*`, `framework.*`, `runtime.*`,
//! `library.*`, `build.*`.
//!
//! Text markers are deliberately kept in fixed arrays so the resulting evidence
//! order is deterministic. Generic words are rated below high-yield; only
//! runtime-distinctive markers (the webpack loader, Next.js data, Nuxt state,
//! Deno/Bun globals, and similar) are promoted.

use crate::signal::{Collector, Confidence, Kind, Signal};

/// One group of text needles that share an id, confidence, and detail line.
struct TextRule {
    id: &'static str,
    kind: Kind,
    name: &'static str,
    confidence: Confidence,
    high_yield: bool,
    detail: &'static str,
    needles: &'static [&'static str],
}

/// Records every matching needle. Duplicate ids are merged by the collector,
/// which keeps the highest confidence and the union of evidence.
fn collect_text(collector: &mut Collector<'_, '_>, rules: &[TextRule]) {
    for rule in rules {
        for needle in rule.needles {
            collector.marker(
                Signal::new(
                    rule.id,
                    rule.kind,
                    rule.name,
                    rule.confidence,
                    rule.high_yield,
                    rule.detail,
                ),
                needle,
            );
        }
    }
}

/// Registers technology signals.
pub fn collect(collector: &mut Collector<'_, '_>) {
    let rules: &[TextRule] = &[
        // Bundlers.
        TextRule {
            id: "bundler.webpack",
            kind: Kind::Bundler,
            name: "webpack",
            confidence: Confidence::High,
            high_yield: true,
            detail: "webpack runtime loader marker",
            needles: &["__webpack_require__"],
        },
        TextRule {
            id: "bundler.webpack",
            kind: Kind::Bundler,
            name: "webpack",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "webpack bundle marker",
            needles: &["webpackJsonp", "__webpack_exports__", "__webpack_modules__"],
        },
        TextRule {
            id: "bundler.esbuild",
            kind: Kind::Bundler,
            name: "esbuild",
            confidence: Confidence::High,
            high_yield: true,
            detail: "esbuild CommonJS helper marker",
            needles: &["__commonJS"],
        },
        TextRule {
            id: "bundler.esbuild",
            kind: Kind::Bundler,
            name: "esbuild",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "esbuild interop helper marker",
            needles: &["__toESM", "__defProp", "__require"],
        },
        TextRule {
            id: "bundler.vite",
            kind: Kind::Bundler,
            name: "vite",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Vite dependency map marker",
            needles: &["__vite__mapDeps"],
        },
        TextRule {
            id: "bundler.vite",
            kind: Kind::Bundler,
            name: "vite",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Vite development client path",
            needles: &["/@vite/client"],
        },
        TextRule {
            id: "bundler.browserify",
            kind: Kind::Bundler,
            name: "browserify",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "browserify require shim",
            needles: &["require=(function"],
        },
        TextRule {
            id: "bundler.browserify",
            kind: Kind::Bundler,
            name: "browserify",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "browserify text marker",
            needles: &["browserify"],
        },
        TextRule {
            id: "bundler.parcel",
            kind: Kind::Bundler,
            name: "parcel",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Parcel module loader marker",
            needles: &["parcelRequire"],
        },
        TextRule {
            id: "bundler.turbopack",
            kind: Kind::Bundler,
            name: "turbopack",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Turbopack module loader marker",
            needles: &["__turbopack_require__"],
        },
        TextRule {
            id: "bundler.rollup",
            kind: Kind::Bundler,
            name: "rollup",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "rollup banner or helper path",
            needles: &["rollupjs.org", "@rollup/", "/* rollup", "// rollup"],
        },
        TextRule {
            id: "bundler.rollup",
            kind: Kind::Bundler,
            name: "rollup",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "rollup text marker",
            needles: &["rollup"],
        },
        TextRule {
            id: "bundler.swc",
            kind: Kind::Bundler,
            name: "swc",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "SWC interop helper marker",
            needles: &["_interop_require_default"],
        },
        TextRule {
            id: "bundler.babel",
            kind: Kind::Bundler,
            name: "babel",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Babel runtime helper path",
            needles: &["@babel/runtime"],
        },
        TextRule {
            id: "bundler.babel",
            kind: Kind::Bundler,
            name: "babel",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Babel interop helper marker",
            needles: &["_interopRequireDefault"],
        },
        // Frameworks.
        TextRule {
            id: "framework.react",
            kind: Kind::Framework,
            name: "React",
            confidence: Confidence::High,
            high_yield: false,
            detail: "React runtime or DevTools hook marker",
            needles: &["react.production.min.js", "__REACT_DEVTOOLS_GLOBAL_HOOK__"],
        },
        TextRule {
            id: "framework.react",
            kind: Kind::Framework,
            name: "React",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "React JSX runtime or DOM package marker",
            needles: &["react/jsx-runtime", "react-dom"],
        },
        TextRule {
            id: "framework.nextjs",
            kind: Kind::Framework,
            name: "Next.js",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Next.js page data or static asset marker",
            needles: &["__NEXT_DATA__", "_next/static"],
        },
        TextRule {
            id: "framework.nextjs",
            kind: Kind::Framework,
            name: "Next.js",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Next.js streaming or internal path marker",
            needles: &["__next_f", "next/dist"],
        },
        TextRule {
            id: "framework.vue",
            kind: Kind::Framework,
            name: "Vue",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Vue global marker",
            needles: &["__VUE__"],
        },
        TextRule {
            id: "framework.vue",
            kind: Kind::Framework,
            name: "Vue",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Vue router or application factory marker",
            needles: &["vue-router", "createApp("],
        },
        TextRule {
            id: "framework.nuxt",
            kind: Kind::Framework,
            name: "Nuxt",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Nuxt hydration state marker",
            needles: &["__NUXT__"],
        },
        TextRule {
            id: "framework.nuxt",
            kind: Kind::Framework,
            name: "Nuxt",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Nuxt build asset path",
            needles: &["_nuxt/"],
        },
        TextRule {
            id: "framework.angular",
            kind: Kind::Framework,
            name: "Angular",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Angular version attribute or compiled helper marker",
            needles: &["ng-version", "ɵɵ"],
        },
        TextRule {
            id: "framework.angular",
            kind: Kind::Framework,
            name: "Angular",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "Angular text marker",
            needles: &["angular"],
        },
        TextRule {
            id: "framework.svelte",
            kind: Kind::Framework,
            name: "Svelte",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Svelte internal runtime marker",
            needles: &["svelte/internal", "__svelte"],
        },
        TextRule {
            id: "framework.solid",
            kind: Kind::Framework,
            name: "Solid",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "SolidJS package marker",
            needles: &["solid-js"],
        },
        TextRule {
            id: "framework.remix",
            kind: Kind::Framework,
            name: "Remix",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Remix hydration context marker",
            needles: &["__remixContext"],
        },
        TextRule {
            id: "framework.astro",
            kind: Kind::Framework,
            name: "Astro",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Astro island hydration marker",
            needles: &["astro-island"],
        },
        TextRule {
            id: "framework.gatsby",
            kind: Kind::Framework,
            name: "Gatsby",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Gatsby bootstrap global marker",
            needles: &["___gatsby"],
        },
        // Runtimes.
        TextRule {
            id: "runtime.node",
            kind: Kind::Runtime,
            name: "Node.js",
            confidence: Confidence::High,
            high_yield: false,
            detail: "Node.js version object marker",
            needles: &["process.versions.node"],
        },
        TextRule {
            id: "runtime.node",
            kind: Kind::Runtime,
            name: "Node.js",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "Node.js builtin scheme marker",
            needles: &["node:"],
        },
        TextRule {
            id: "runtime.browser",
            kind: Kind::Runtime,
            name: "Browser",
            confidence: Confidence::High,
            high_yield: false,
            detail: "browser DOM or Web Storage API marker",
            needles: &[
                "document.createElement",
                "window.document",
                "window.location",
                "window.localStorage",
                "navigator.userAgent",
                "document.cookie",
                "requestAnimationFrame(",
            ],
        },
        TextRule {
            id: "runtime.browser",
            kind: Kind::Runtime,
            name: "Browser",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "browser global namespace marker",
            needles: &["window.", "document.", "navigator."],
        },
        TextRule {
            id: "runtime.web_worker",
            kind: Kind::Runtime,
            name: "Web Worker",
            confidence: Confidence::High,
            high_yield: true,
            detail: "dedicated worker global scope marker",
            needles: &[
                "importScripts(",
                "DedicatedWorkerGlobalScope",
                "WorkerGlobalScope",
                "self.onmessage",
                "self.postMessage(",
            ],
        },
        TextRule {
            id: "runtime.web_worker",
            kind: Kind::Runtime,
            name: "Web Worker",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "worker construction or postMessage marker",
            needles: &["new Worker(", "postMessage("],
        },
        TextRule {
            id: "runtime.service_worker",
            kind: Kind::Runtime,
            name: "Service Worker",
            confidence: Confidence::High,
            high_yield: true,
            detail: "service worker registration or lifecycle marker",
            needles: &[
                "serviceWorker.register",
                "clients.claim(",
                "skipWaiting(",
                "self.addEventListener('fetch'",
                "self.addEventListener(\"fetch\"",
            ],
        },
        TextRule {
            id: "runtime.node_worker",
            kind: Kind::Runtime,
            name: "Node.js worker thread",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Node.js worker_threads module marker",
            needles: &["worker_threads", "parentPort", "isMainThread"],
        },
        TextRule {
            id: "runtime.electron",
            kind: Kind::Runtime,
            name: "Electron",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Electron main or renderer process marker",
            needles: &[
                "process.versions.electron",
                "ipcRenderer",
                "ipcMain",
                "contextBridge",
                "require('electron')",
                "require(\"electron\")",
            ],
        },
        TextRule {
            id: "runtime.deno",
            kind: Kind::Runtime,
            name: "Deno",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Deno global namespace marker",
            needles: &["Deno."],
        },
        TextRule {
            id: "runtime.bun",
            kind: Kind::Runtime,
            name: "Bun",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Bun global namespace marker",
            needles: &["Bun."],
        },
        // Libraries.
        TextRule {
            id: "library.jquery",
            kind: Kind::Library,
            name: "jQuery",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "jQuery global or distribution marker",
            needles: &["jQuery", "jquery.min.js"],
        },
        TextRule {
            id: "library.jquery",
            kind: Kind::Library,
            name: "jQuery",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "jQuery text marker",
            needles: &["jquery"],
        },
        TextRule {
            id: "library.lodash",
            kind: Kind::Library,
            name: "Lodash",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Lodash distribution or version marker",
            needles: &["lodash.min.js", "_.VERSION"],
        },
        TextRule {
            id: "library.lodash",
            kind: Kind::Library,
            name: "Lodash",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "Lodash text marker",
            needles: &["lodash"],
        },
        TextRule {
            id: "library.axios",
            kind: Kind::Library,
            name: "axios",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "axios import or factory marker",
            needles: &[
                "from 'axios'",
                "from \"axios\"",
                "require('axios')",
                "require(\"axios\")",
                "axios.create(",
            ],
        },
        TextRule {
            id: "library.axios",
            kind: Kind::Library,
            name: "axios",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "axios text marker",
            needles: &["axios"],
        },
        TextRule {
            id: "library.express",
            kind: Kind::Library,
            name: "Express",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Express import or router marker",
            needles: &[
                "require('express')",
                "require(\"express\")",
                "from 'express'",
                "from \"express\"",
                "express.Router",
                "express()",
            ],
        },
        TextRule {
            id: "library.moment",
            kind: Kind::Library,
            name: "Moment.js",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Moment.js call or distribution marker",
            needles: &[
                "moment.min.js",
                "moment.locale(",
                "from 'moment'",
                "require('moment')",
                "moment(",
            ],
        },
        TextRule {
            id: "library.dayjs",
            kind: Kind::Library,
            name: "Day.js",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Day.js call or import marker",
            needles: &["dayjs.min.js", "dayjs(", "from 'dayjs'", "require('dayjs')"],
        },
        TextRule {
            id: "library.zod",
            kind: Kind::Library,
            name: "Zod",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Zod import or schema factory marker",
            needles: &["from 'zod'", "require('zod')", "z.object(", "zod"],
        },
        TextRule {
            id: "library.graphql",
            kind: Kind::Library,
            name: "GraphQL",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "GraphQL library or document marker",
            needles: &["graphql", "GraphQL", "gql`"],
        },
        TextRule {
            id: "library.socketio",
            kind: Kind::Library,
            name: "Socket.IO",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Socket.IO package or connection marker",
            needles: &["socket.io", "io.connect(", "__socketio"],
        },
        TextRule {
            id: "library.threejs",
            kind: Kind::Library,
            name: "three.js",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "three.js namespace or distribution marker",
            needles: &[
                "THREE.",
                "three.module.js",
                "three.min.js",
                "from 'three'",
                "require('three')",
            ],
        },
        TextRule {
            id: "library.d3",
            kind: Kind::Library,
            name: "D3",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "D3 selection, scale, or distribution marker",
            needles: &[
                "d3.select",
                "d3.scale",
                "d3.min.js",
                "from 'd3'",
                "require('d3')",
            ],
        },
        TextRule {
            id: "library.sentry",
            kind: Kind::Library,
            name: "Sentry",
            confidence: Confidence::High,
            high_yield: true,
            detail: "Sentry SDK package, DSN, or injected debug-id marker",
            needles: &[
                "_sentryDebugIds",
                "__SENTRY__",
                "@sentry/browser",
                "@sentry/node",
                "@sentry/react",
                "@sentry/vue",
                "@sentry/angular",
                "@sentry/svelte",
                "sentry.io",
            ],
        },
        TextRule {
            id: "library.sentry",
            kind: Kind::Library,
            name: "Sentry",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "Sentry SDK API or tracing header marker",
            needles: &[
                "Sentry.init(",
                "Sentry.captureException(",
                "Sentry.captureMessage(",
                "Sentry.addBreadcrumb(",
                "sentry-trace",
            ],
        },
        // Build artifacts.
        TextRule {
            id: "build.source_map",
            kind: Kind::Build,
            name: "source map",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "source map reference",
            needles: &["sourceMappingURL"],
        },
    ];

    collect_text(collector, rules);
}

#[cfg(test)]
mod tests {
    use crate::signal::Signal;
    use crate::signal::{Confidence, Kind, Report};
    use std::path::Path;

    fn signal<'a>(report: &'a Report, id: &str) -> &'a Signal {
        report
            .signals
            .iter()
            .find(|signal| signal.id == id)
            .unwrap_or_else(|| panic!("missing signal {id}"))
    }

    fn assert_evidence_in_bounds(report: &Report, source: &str) {
        for signal in &report.signals {
            for evidence in &signal.evidence {
                assert!(
                    evidence.start <= evidence.end,
                    "{} has reversed evidence span",
                    signal.id
                );
                assert!(
                    evidence.end as usize <= source.len(),
                    "{} evidence exceeds source",
                    signal.id
                );
            }
        }
    }

    #[test]
    fn webpack_runtime_marker_is_high_yield() {
        let source = "const req = __webpack_require__('./index.js');";
        let report = Report::run(Path::new("x.js"), source);
        let webpack = signal(&report, "bundler.webpack");
        assert_eq!(webpack.kind, Kind::Bundler);
        assert_eq!(webpack.confidence, Confidence::High);
        assert!(webpack.high_yield);
        assert_eq!(webpack.evidence.len(), 1);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn esbuild_and_vite_characteristic_markers_are_high_yield() {
        let source = "const a = __commonJS({}); const b = __vite__mapDeps([]);";
        let report = Report::run(Path::new("x.js"), source);
        for id in ["bundler.esbuild", "bundler.vite"] {
            let found = signal(&report, id);
            assert_eq!(found.kind, Kind::Bundler);
            assert!(found.high_yield, "{id} should be high-yield");
            assert_eq!(found.confidence, Confidence::High);
        }
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn nextjs_and_react_markers_are_classified() {
        let source = "self.__NEXT_DATA__ = {}; fetch('/_next/static/chunks/main.js');\nconst hook = window.__REACT_DEVTOOLS_GLOBAL_HOOK__;";
        let report = Report::run(Path::new("x.js"), source);
        let next = signal(&report, "framework.nextjs");
        assert_eq!(next.kind, Kind::Framework);
        assert!(next.high_yield);
        assert_eq!(next.confidence, Confidence::High);
        let react = signal(&report, "framework.react");
        assert_eq!(react.kind, Kind::Framework);
        assert!(!react.high_yield);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn runtimes_and_libraries_keep_expected_high_yield() {
        let source = "console.log(Deno.version); Bun.serve({}); const $ = jQuery;";
        let report = Report::run(Path::new("x.js"), source);
        for id in ["runtime.deno", "runtime.bun"] {
            let runtime = signal(&report, id);
            assert_eq!(runtime.kind, Kind::Runtime);
            assert!(runtime.high_yield);
        }
        let jquery = signal(&report, "library.jquery");
        assert_eq!(jquery.kind, Kind::Library);
        assert!(!jquery.high_yield);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn browser_and_worker_runtimes_are_classified() {
        let source = "window.localStorage.getItem('x');\nself.postMessage('ready');\nnavigator.serviceWorker.register('/sw.js');\nconst { Worker } = require('worker_threads');";
        let report = Report::run(Path::new("x.js"), source);
        let browser = signal(&report, "runtime.browser");
        assert_eq!(browser.kind, Kind::Runtime);
        assert_eq!(browser.confidence, Confidence::High);
        assert!(!browser.high_yield);
        for id in [
            "runtime.web_worker",
            "runtime.service_worker",
            "runtime.node_worker",
        ] {
            let runtime = signal(&report, id);
            assert_eq!(runtime.kind, Kind::Runtime);
            assert!(runtime.high_yield, "{id} should be high-yield");
            assert_eq!(runtime.confidence, Confidence::High);
        }
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn electron_and_sentry_markers_are_detected() {
        let source = "const { ipcRenderer } = require('electron');\nSentry.init({ dsn: 'https://key@o1.ingest.sentry.io/1' });";
        let report = Report::run(Path::new("x.js"), source);
        let electron = signal(&report, "runtime.electron");
        assert_eq!(electron.kind, Kind::Runtime);
        assert_eq!(electron.confidence, Confidence::High);
        assert!(electron.high_yield);
        let sentry = signal(&report, "library.sentry");
        assert_eq!(sentry.kind, Kind::Library);
        assert_eq!(sentry.confidence, Confidence::High);
        assert!(sentry.high_yield);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn generic_sentry_api_is_not_high_yield() {
        let source = "Sentry.captureMessage('hello');";
        let report = Report::run(Path::new("x.js"), source);
        let sentry = signal(&report, "library.sentry");
        assert_eq!(sentry.kind, Kind::Library);
        assert_eq!(sentry.confidence, Confidence::Medium);
        assert!(!sentry.high_yield);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn generic_words_are_not_high_yield() {
        let source = "var webpackJsonp = []; var bundler = 'rollup'; const app = createApp({});";
        let report = Report::run(Path::new("x.js"), source);
        for id in ["bundler.webpack", "bundler.rollup", "framework.vue"] {
            let found = signal(&report, id);
            assert!(
                !found.high_yield,
                "{id} must not be high-yield when generic"
            );
        }
        assert_eq!(
            signal(&report, "bundler.webpack").confidence,
            Confidence::Medium
        );
        assert_eq!(
            signal(&report, "bundler.rollup").confidence,
            Confidence::Low
        );
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn library_and_source_map_markers_are_detected() {
        let source = "import axios from 'axios';\nd3.select('body');\nnew THREE.Scene();\nconst app = express();\n//# sourceMappingURL=main.js.map";
        let report = Report::run(Path::new("x.js"), source);
        for id in [
            "library.axios",
            "library.d3",
            "library.threejs",
            "library.express",
            "build.source_map",
        ] {
            let found = signal(&report, id);
            assert!(
                !found.high_yield,
                "{id} is not a high-yield technology marker"
            );
        }
        assert_eq!(signal(&report, "build.source_map").kind, Kind::Build);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn plain_source_has_no_high_yield_false_positives() {
        let source = "const answer = 40 + 2;\nfunction add(a, b) { return a + b; }\nconsole.log(add(answer, 1));\n";
        let report = Report::run(Path::new("x.js"), source);
        assert!(
            report.signals.iter().all(|signal| !signal.high_yield),
            "plain source produced high-yield signals: {report:?}"
        );
        assert_evidence_in_bounds(&report, source);
    }
}
