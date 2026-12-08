use std::collections::BTreeMap;

use crate::sandbox::diff::extract_seed_inputs;
use crate::sandbox::trace::{instrument_for_trace, summarize_traces, synthesize_cfg_skeleton};
use crate::sandbox::{BranchCoverage, BranchTraceEvent, PcTraceEvent, SandboxTrace, ValueSummary};

#[test]
fn instruments_cff_switch_and_branches_with_oxc() {
    let source = r#"
function run(n) {
    let s = 1;
    while (s !== 0) {
        switch (s) {
            case 1:
                if (n > 5) { s = 2; } else { s = 3; }
                break;
            case 2:
                return 100;
            case 3:
                return 200;
        }
    }
}
"#;
    let inst = instrument_for_trace(source).expect("expected loop switch instrumentation");
    assert!(
        inst.code.contains("__sb_record_pc(1, String(s));"),
        "{}",
        inst.code
    );
    assert!(
        inst.code.contains("__sb_record_pc(2, String(s));"),
        "{}",
        inst.code
    );
    assert!(
        inst.code.contains("__sb_record_branch(0, Boolean(n > 5))"),
        "{}",
        inst.code
    );
    assert_eq!(inst.entry_pc, Some(1));
    assert_eq!(inst.branch_count, 1);
    assert_eq!(inst.case_bodies.len(), 3);
}

#[test]
fn multise_merges_constant_set_and_top_summaries() {
    let t1 = SandboxTrace {
        pc_trace: vec![
            PcTraceEvent {
                pc: 1,
                state: "1".to_owned(),
            },
            PcTraceEvent {
                pc: 2,
                state: "a".to_owned(),
            },
        ],
        branch_trace: vec![BranchTraceEvent { id: 0, taken: true }],
        ..SandboxTrace::default()
    };
    let t2 = SandboxTrace {
        pc_trace: vec![
            PcTraceEvent {
                pc: 1,
                state: "1".to_owned(),
            },
            PcTraceEvent {
                pc: 3,
                state: "b".to_owned(),
            },
        ],
        branch_trace: vec![BranchTraceEvent {
            id: 0,
            taken: false,
        }],
        ..SandboxTrace::default()
    };
    let mut multi_traces = vec![t1, t2];
    for i in 0..20 {
        multi_traces.push(SandboxTrace {
            pc_trace: vec![PcTraceEvent {
                pc: 4,
                state: format!("v{i}"),
            }],
            ..SandboxTrace::default()
        });
    }

    let summary = summarize_traces(&multi_traces);
    assert_eq!(
        summary.pc_values.get(&1),
        Some(&ValueSummary::Constant("1".to_owned()))
    );
    assert_eq!(summary.branches.get(&0), Some(&BranchCoverage::Both));
    assert!(
        summary
            .transitions
            .get(&1)
            .is_some_and(|s| s.contains(&2) && s.contains(&3))
    );
    assert_eq!(summary.pc_values.get(&4), Some(&ValueSummary::Top));
}

#[test]
fn synthesizes_cfg_skeleton_through_ramsey_structurer() {
    let mut case_bodies = BTreeMap::new();
    case_bodies.insert(1, vec!["let x = 1;".to_owned()]);
    case_bodies.insert(2, vec!["return x + 10;".to_owned()]);
    case_bodies.insert(3, vec!["return x + 20;".to_owned()]);

    let summary = summarize_traces(&[
        SandboxTrace {
            pc_trace: vec![
                PcTraceEvent {
                    pc: 1,
                    state: "1".to_owned(),
                },
                PcTraceEvent {
                    pc: 2,
                    state: "2".to_owned(),
                },
            ],
            ..SandboxTrace::default()
        },
        SandboxTrace {
            pc_trace: vec![
                PcTraceEvent {
                    pc: 1,
                    state: "1".to_owned(),
                },
                PcTraceEvent {
                    pc: 3,
                    state: "3".to_owned(),
                },
            ],
            ..SandboxTrace::default()
        },
    ]);

    let structured = synthesize_cfg_skeleton(&case_bodies, &summary, Some(1))
        .expect("expected structured CFG skeleton");
    assert!(structured.contains("let x = 1;"), "{structured}");
    assert!(structured.contains("return x + 10;"), "{structured}");
    assert!(structured.contains("return x + 20;"), "{structured}");
}

#[test]
fn extracts_deterministic_ast_seed_inputs() {
    let src = r#"function check(k) { if (k === 42 || k === "secret") return 1; return -5; }"#;
    let seeds = extract_seed_inputs(src);
    assert!(seeds.contains(&"42".to_owned()), "{seeds:?}");
    assert!(seeds.contains(&"\"secret\"".to_owned()), "{seeds:?}");
    assert!(!seeds.is_empty());
}

#[cfg(feature = "sandbox-boa")]
mod boa_tests {
    use std::path::Path;

    use crate::sandbox::trace::trace_and_synthesize;
    use crate::sandbox::{
        DiffEquivalence, SandboxConfig, differential_check, run_sandboxed, unpack_via_sandbox,
    };
    use crate::{Options, Report};

    #[test]
    fn sandbox_is_deterministic_across_clock_and_random() {
        let src = r#"
const t0 = Date.now();
const r1 = Math.random();
const r2 = Math.random();
const p1 = performance.now();
const p2 = performance.now();
console.log(t0, r1, r2, p1, p2);
t0 + ":" + r1 + ":" + p2;
"#;
        let cfg = SandboxConfig::default();
        let a = run_sandboxed(src, &cfg);
        let b = run_sandboxed(src, &cfg);
        assert_eq!(a, b);
        assert!(a.exception.is_none(), "{:?}", a.exception);
        assert_eq!(a.console_log.len(), 1);
        assert!(
            a.console_log[0].starts_with("1700000000000 "),
            "{:?}",
            a.console_log
        );
    }

    #[test]
    fn sandbox_enforces_loop_and_recursion_limits() {
        let cfg = SandboxConfig {
            max_loop_iterations: 200,
            max_recursion: 32,
            ..SandboxConfig::default()
        };

        let inf_loop = run_sandboxed("while (true) {}", &cfg);
        assert!(inf_loop.hit_limit, "{inf_loop:?}");
        assert!(inf_loop.exception.is_some());

        let inf_rec = run_sandboxed("function f() { return f(); } f();", &cfg);
        assert!(inf_rec.hit_limit, "{inf_rec:?}");
        assert!(inf_rec.exception.is_some());
    }

    #[test]
    fn sandbox_enforces_allocation_guards_on_repeat_array_and_typed_array() {
        let cfg = SandboxConfig {
            max_alloc_elements: 256,
            ..SandboxConfig::default()
        };

        let rep = run_sandboxed("'x'.repeat(10000);", &cfg);
        assert!(rep.hit_limit, "{rep:?}");
        assert!(
            rep.exception
                .as_deref()
                .is_some_and(|e| e.contains("SandboxAllocationLimit"))
        );

        let arr = run_sandboxed("new Array(10000);", &cfg);
        assert!(arr.hit_limit, "{arr:?}");

        let buf = run_sandboxed("new ArrayBuffer(100000);", &cfg);
        assert!(buf.hit_limit, "{buf:?}");

        let ta = run_sandboxed("new Uint8Array(10000);", &cfg);
        assert!(ta.hit_limit, "{ta:?}");
    }

    #[test]
    fn sandbox_captures_eval_and_function_payloads_and_unpacks() {
        let src = r#"
const b64 = "Y29uc29sZS5sb2coInVucGFja2VkIik7IDIxICogMjs=";
eval(atob(b64));
const fn1 = new Function("a", "return a + 1;");
fn1(4);
"#;
        let cfg = SandboxConfig::default();
        let trace = run_sandboxed(src, &cfg);
        assert!(trace.exception.is_none(), "{:?}", trace.exception);
        assert_eq!(trace.console_log, vec!["unpacked"]);
        assert!(
            trace
                .eval_captures
                .iter()
                .any(|c| c.kind == "eval" && c.code.contains("unpacked"))
        );
        assert!(
            trace
                .eval_captures
                .iter()
                .any(|c| c.kind == "Function" && c.code.contains("a + 1"))
        );

        let unpacked = unpack_via_sandbox("eval(atob(\"Y29uc29sZS5sb2coImhlbGxvIik7\"));", &cfg)
            .expect("expected unpacked payload");
        assert_eq!(unpacked.payloads, vec!["console.log(\"hello\");"]);
    }

    #[test]
    fn sandbox_records_proxy_dom_and_webext_host_accesses() {
        let src = r#"
const ua = window.navigator.userAgent;
document.cookie = "sid=1";
chrome.runtime.sendMessage({ ok: true });
String(ua);
"#;
        let trace = run_sandboxed(src, &SandboxConfig::default());
        assert!(trace.exception.is_none(), "{:?}", trace.exception);
        assert!(
            trace
                .host_accesses
                .iter()
                .any(|h| h.root == "navigator" && h.op == "get" && h.path == "userAgent"),
            "{:?}",
            trace.host_accesses
        );
        assert!(
            trace
                .host_accesses
                .iter()
                .any(|h| h.root == "document" && h.op == "set" && h.path == "cookie"),
            "{:?}",
            trace.host_accesses
        );
        assert!(
            trace
                .host_accesses
                .iter()
                .any(|h| h.root == "chrome" && h.op == "call" && h.path == "runtime.sendMessage"),
            "{:?}",
            trace.host_accesses
        );
    }

    #[test]
    fn sandbox_traces_opaque_hash_cff_and_synthesizes_structured_cfg() {
        let src = r#"
function dispatch(flag) {
    let h = 0x11;
    let out = 0;
    while (h !== 0) {
        switch (h) {
            case 17:
                out += 10;
                h = flag ? ((h * 3) ^ 19) : 0x44;
                break;
            case 32:
                out += 5;
                h = 0;
                break;
            case 68:
                out += 9;
                h = 0;
                break;
        }
    }
    return out;
}
"#;
        let harnesses = vec!["dispatch(true);".to_owned(), "dispatch(false);".to_owned()];
        let res = trace_and_synthesize(src, &harnesses, &SandboxConfig::default())
            .expect("expected trace synthesis result");
        assert!(
            res.summary
                .transitions
                .get(&17)
                .is_some_and(|s| s.contains(&32) && s.contains(&68))
        );
        let structured = res.structured_js.expect("expected structured skeleton");
        assert!(structured.contains("out += 10;"), "{structured}");
        assert!(structured.contains("out += 5;"), "{structured}");
        assert!(structured.contains("out += 9;"), "{structured}");
    }

    #[test]
    fn sandbox_differential_oracle_accepts_equivalent_and_detects_divergence() {
        let cfg = SandboxConfig::default();
        let orig = "function add1(x) { return (x | 0) + 1; }\nconsole.log(add1(4));";
        let eq = "function add1(n) { return (n | 0) + 1; }\nconsole.log(add1(4));";
        assert_eq!(
            differential_check(orig, eq, &cfg),
            DiffEquivalence::Equivalent
        );

        let ret_bad = "function add1(x) { return (x | 0) + 2; }\nconsole.log(add1(4));";
        assert!(matches!(
            differential_check(orig, ret_bad, &cfg),
            DiffEquivalence::Diverged { .. }
        ));

        let neg_zero_orig = "function z() { return -0; }\nObject.is(z(), -0);";
        let neg_zero_bad = "function z() { return 0; }\nObject.is(z(), -0);";
        assert!(matches!(
            differential_check(neg_zero_orig, neg_zero_bad, &cfg),
            DiffEquivalence::Diverged { .. }
        ));

        let exc_orig = "throw new TypeError('bad');";
        let exc_bad = "42;";
        assert!(matches!(
            differential_check(exc_orig, exc_bad, &cfg),
            DiffEquivalence::Diverged { .. }
        ));
    }

    #[test]
    fn pipeline_with_allow_sandbox_unpacks_dynamic_eval_payload() {
        // Host-gated dynamic eval (reads `window.navigator` proxy stub) that static
        // `eval::Machine` intentionally leaves opaque, unpacked via `--allow-sandbox`.
        let src = r#"
const encoded = (function () {
    if (typeof window.navigator !== "function") return "";
    let s = "";
    const codes = [99, 111, 110, 115, 111, 108, 101, 46, 108, 111, 103, 40, 34, 115, 98, 95, 111, 107, 34, 41, 59];
    for (let i = 0; i < codes.length; i++) {
        s += String.fromCharCode(codes[i] ^ (i & 0));
    }
    return s;
})();
eval(encoded);
"#;
        let opts = Options {
            allow_sandbox: true,
            ..Options::default()
        };
        let report = Report::run(Path::new("dynamic_eval.js"), src, &opts);
        let out = report.flat_source();
        assert!(out.contains("sb_ok"), "{out}");
        assert!(
            report
                .manifest
                .modules
                .iter()
                .any(|m| m.issues.iter().any(|i| i.kind == "sandbox-unpack")),
            "{:?}",
            report.manifest.modules
        );
    }
}
