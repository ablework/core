//! Deterministic pure-Rust `boa_engine` sandbox executor (Blueprint H).
//!
//! Enforces `FixedClock`, strict `RuntimeLimits`, Mulberry32 PRNG, allocation-capped
//! `String.prototype.repeat`/`Array`/`ArrayBuffer`/TypedArray constructors, recording
//! `eval`/`Function`/`AsyncFunction`/`GeneratorFunction`/`setTimeout` hooks, and
//! recording `Proxy` DOM/Node/WebExtension stubs.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use boa_engine::context::time::FixedClock;
use boa_engine::gc::{Finalize, Trace};
use boa_engine::value::JsVariant;
use boa_engine::{Context, JsArgs, JsResult, JsValue, NativeFunction, Source, js_string};

use crate::sandbox::{
    BranchTraceEvent, DynamicEvalCapture, HostAccess, PcTraceEvent, SandboxConfig, SandboxTrace,
    SandboxUnpackResult,
};

#[derive(Default)]
struct TraceCollector {
    max_events: usize,
    max_capture_bytes: usize,
    captured_bytes: usize,
    console_log: Vec<String>,
    eval_captures: Vec<DynamicEvalCapture>,
    host_accesses: Vec<HostAccess>,
    pc_trace: Vec<PcTraceEvent>,
    branch_trace: Vec<BranchTraceEvent>,
}

impl TraceCollector {
    fn new(config: &SandboxConfig) -> Self {
        Self {
            max_events: config.max_trace_events,
            max_capture_bytes: config.max_capture_bytes,
            ..Self::default()
        }
    }
}

#[derive(Clone)]
struct SharedCollector(Rc<RefCell<TraceCollector>>);

impl Finalize for SharedCollector {}

// SAFETY: `TraceCollector` stores only owned Rust strings, integers, and booleans;
// it never holds any `boa_gc::Gc` pointers.
unsafe impl Trace for SharedCollector {
    boa_engine::gc::empty_trace!();
}

fn register_collectors(ctx: &mut Context, collector: &SharedCollector) -> JsResult<()> {
    let eval_fn = NativeFunction::from_copy_closure_with_captures(
        |_this, args, col, ctx| {
            let kind = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let code = args
                .get_or_undefined(1)
                .to_string(ctx)?
                .to_std_string_escaped();
            let mut inner = col.0.borrow_mut();
            if inner.eval_captures.len() < inner.max_events
                && inner.captured_bytes.saturating_add(code.len()) <= inner.max_capture_bytes
            {
                inner.captured_bytes += code.len();
                inner.eval_captures.push(DynamicEvalCapture { kind, code });
            }
            Ok(JsValue::undefined())
        },
        collector.clone(),
    );
    ctx.register_global_builtin_callable(js_string!("__sb_record_eval"), 2, eval_fn)?;

    let host_fn = NativeFunction::from_copy_closure_with_captures(
        |_this, args, col, ctx| {
            let root = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let op = args
                .get_or_undefined(1)
                .to_string(ctx)?
                .to_std_string_escaped();
            let path = args
                .get_or_undefined(2)
                .to_string(ctx)?
                .to_std_string_escaped();
            let mut inner = col.0.borrow_mut();
            if inner.host_accesses.len() < inner.max_events {
                inner.host_accesses.push(HostAccess { root, op, path });
            }
            Ok(JsValue::undefined())
        },
        collector.clone(),
    );
    ctx.register_global_builtin_callable(js_string!("__sb_record_host"), 3, host_fn)?;

    let console_fn = NativeFunction::from_copy_closure_with_captures(
        |_this, args, col, ctx| {
            let text = args
                .get_or_undefined(0)
                .to_string(ctx)?
                .to_std_string_escaped();
            let mut inner = col.0.borrow_mut();
            if inner.console_log.len() < inner.max_events
                && inner.captured_bytes.saturating_add(text.len()) <= inner.max_capture_bytes
            {
                inner.captured_bytes += text.len();
                inner.console_log.push(text);
            }
            Ok(JsValue::undefined())
        },
        collector.clone(),
    );
    ctx.register_global_builtin_callable(js_string!("__sb_record_console"), 1, console_fn)?;

    let pc_fn = NativeFunction::from_copy_closure_with_captures(
        |_this, args, col, ctx| {
            let pc_num = args.get_or_undefined(0).to_number(ctx).unwrap_or(0.0);
            let pc = if pc_num.is_finite() { pc_num as i64 } else { 0 };
            let state = args
                .get_or_undefined(1)
                .to_string(ctx)?
                .to_std_string_escaped();
            let mut inner = col.0.borrow_mut();
            if inner.pc_trace.len() < inner.max_events {
                inner.pc_trace.push(PcTraceEvent { pc, state });
            }
            Ok(JsValue::undefined())
        },
        collector.clone(),
    );
    ctx.register_global_builtin_callable(js_string!("__sb_record_pc"), 2, pc_fn)?;

    let branch_fn = NativeFunction::from_copy_closure_with_captures(
        |_this, args, col, _ctx| {
            let id_val = args.get_or_undefined(0).as_number().unwrap_or(0.0);
            let id = if id_val.is_finite() && id_val >= 0.0 {
                id_val as usize
            } else {
                0
            };
            let taken = args.get_or_undefined(1).to_boolean();
            let mut inner = col.0.borrow_mut();
            if inner.branch_trace.len() < inner.max_events {
                inner.branch_trace.push(BranchTraceEvent { id, taken });
            }
            Ok(JsValue::new(taken))
        },
        collector.clone(),
    );
    ctx.register_global_builtin_callable(js_string!("__sb_record_branch"), 2, branch_fn)?;

    Ok(())
}

fn build_bootstrap_prelude(config: &SandboxConfig) -> String {
    let max_alloc = config.max_alloc_elements;
    let exec_eval = if config.execute_captured_eval {
        "true"
    } else {
        "false"
    };
    format!(
        r#"(function(global) {{
    "use strict";
    const MAX_ALLOC = {max_alloc};
    const EXEC_EVAL = {exec_eval};
    const recEval = global.__sb_record_eval;
    const recHost = global.__sb_record_host;
    const recConsole = global.__sb_record_console;

    // 1. Deterministic PRNG (Mulberry32).
    let prngState = 0x6D2B79F5;
    Math.random = function() {{
        prngState = (prngState + 0x6D2B79F5) | 0;
        let t = Math.imul(prngState ^ (prngState >>> 15), 1 | prngState);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }};

    // 2. Deterministic performance.now().
    let perfTicks = 0;
    const perfObj = {{
        now: function() {{
            perfTicks += 1;
            return perfTicks;
        }},
        timeOrigin: {epoch}.0
    }};
    global.performance = perfObj;

    // 3. Deterministic console preserving -0.
    function fmtVal(v) {{
        if (typeof v === "number") {{
            if (Object.is(v, -0)) return "-0";
            return String(v);
        }}
        if (v === null) return "null";
        if (v === undefined) return "undefined";
        if (typeof v === "string") return v;
        if (typeof v === "boolean" || typeof v === "bigint" || typeof v === "symbol") return String(v);
        try {{
            const j = JSON.stringify(v);
            return j === undefined ? String(v) : j;
        }} catch (_e) {{
            return "[object]";
        }}
    }}
    const consoleProxy = {{
        log: function() {{ recConsole(Array.prototype.map.call(arguments, fmtVal).join(" ")); }},
        info: function() {{ recConsole(Array.prototype.map.call(arguments, fmtVal).join(" ")); }},
        warn: function() {{ recConsole(Array.prototype.map.call(arguments, fmtVal).join(" ")); }},
        error: function() {{ recConsole(Array.prototype.map.call(arguments, fmtVal).join(" ")); }},
        debug: function() {{ recConsole(Array.prototype.map.call(arguments, fmtVal).join(" ")); }},
    }};
    global.console = consoleProxy;

    // 4. Allocation guards on String.prototype.repeat, Array, ArrayBuffer, and TypedArrays.
    const origRepeat = String.prototype.repeat;
    String.prototype.repeat = function(count) {{
        const n = Number(count);
        if (!Number.isFinite(n) || n < 0 || n > MAX_ALLOC || (this.length * n) > MAX_ALLOC * 4) {{
            throw new RangeError("SandboxAllocationLimit");
        }}
        return origRepeat.call(this, n);
    }};

    const OrigArray = global.Array;
    function GuardedArray() {{
        if (arguments.length === 1 && typeof arguments[0] === "number") {{
            const len = arguments[0];
            if (!Number.isFinite(len) || len < 0 || len > MAX_ALLOC) {{
                throw new RangeError("SandboxAllocationLimit");
            }}
        }}
        return OrigArray.apply(null, arguments);
    }}
    GuardedArray.from = OrigArray.from;
    GuardedArray.isArray = OrigArray.isArray;
    GuardedArray.of = OrigArray.of;
    GuardedArray.prototype = OrigArray.prototype;
    global.Array = GuardedArray;

    const OrigArrayBuffer = global.ArrayBuffer;
    if (typeof OrigArrayBuffer === "function") {{
        function GuardedArrayBuffer(byteLen) {{
            const n = Number(byteLen);
            if (!Number.isFinite(n) || n < 0 || n > MAX_ALLOC * 4) {{
                throw new RangeError("SandboxAllocationLimit");
            }}
            return new OrigArrayBuffer(n);
        }}
        GuardedArrayBuffer.isView = OrigArrayBuffer.isView;
        GuardedArrayBuffer.prototype = OrigArrayBuffer.prototype;
        global.ArrayBuffer = GuardedArrayBuffer;
    }}

    for (const taName of [
        "Uint8Array", "Int8Array", "Uint8ClampedArray",
        "Uint16Array", "Int16Array", "Uint32Array", "Int32Array",
        "Float32Array", "Float64Array"
    ]) {{
        const OrigTA = global[taName];
        if (typeof OrigTA !== "function") continue;
        const GuardedTA = new Proxy(OrigTA, {{
            construct(target, args, newTarget) {{
                if (args.length >= 1 && typeof args[0] === "number") {{
                    if (!Number.isFinite(args[0]) || args[0] < 0 || args[0] > MAX_ALLOC) {{
                        throw new RangeError("SandboxAllocationLimit");
                    }}
                }} else if (args.length >= 1 && args[0] && typeof args[0].length === "number" && args[0].length > MAX_ALLOC) {{
                    throw new RangeError("SandboxAllocationLimit");
                }}
                return Reflect.construct(target, args, newTarget);
            }}
        }});
        global[taName] = GuardedTA;
    }}

    // 5. Recording eval / Function / AsyncFunction / GeneratorFunction / timer hooks.
    const origEval = global.eval;
    const OrigFunction = global.Function;
    let evalDepth = 0;

    global.eval = function(code) {{
        if (typeof code === "string") {{
            recEval("eval", code);
            if (!EXEC_EVAL || evalDepth >= 4) return undefined;
            evalDepth += 1;
            try {{
                return origEval(code);
            }} finally {{
                evalDepth -= 1;
            }}
        }}
        return code;
    }};

    function buildFuncSource(args) {{
        if (args.length === 0) return "function() {{}}";
        const body = String(args[args.length - 1]);
        const params = Array.prototype.slice.call(args, 0, -1).map(String).join(", ");
        return "function(" + params + ") {{\n" + body + "\n}}";
    }}

    function GuardedFunction() {{
        const src = buildFuncSource(arguments);
        recEval("Function", src);
        if (!EXEC_EVAL || evalDepth >= 4) {{
            return function() {{ return undefined; }};
        }}
        evalDepth += 1;
        try {{
            return OrigFunction.apply(null, arguments);
        }} finally {{
            evalDepth -= 1;
        }}
    }}
    GuardedFunction.prototype = OrigFunction.prototype;
    OrigFunction.prototype.constructor = GuardedFunction;
    global.Function = GuardedFunction;

    try {{
        const AsyncFnProto = Object.getPrototypeOf(async function() {{}}).constructor;
        if (typeof AsyncFnProto === "function") {{
            const GuardedAsync = function() {{
                recEval("AsyncFunction", buildFuncSource(arguments));
                if (!EXEC_EVAL || evalDepth >= 4) return async function() {{ return undefined; }};
                return AsyncFnProto.apply(null, arguments);
            }};
            Object.getPrototypeOf(async function() {{}}).constructor = GuardedAsync;
        }}
    }} catch (_e) {{}}

    try {{
        const GenFnProto = Object.getPrototypeOf(function*() {{}}).constructor;
        if (typeof GenFnProto === "function") {{
            const GuardedGen = function() {{
                recEval("GeneratorFunction", buildFuncSource(arguments));
                if (!EXEC_EVAL || evalDepth >= 4) return function*() {{}};
                return GenFnProto.apply(null, arguments);
            }};
            Object.getPrototypeOf(function*() {{}}).constructor = GuardedGen;
        }}
    }} catch (_e) {{}}

    global.setTimeout = function(cb) {{
        if (typeof cb === "string") recEval("setTimeout", cb);
        recHost("timers", "call", "setTimeout");
        return 1;
    }};
    global.setInterval = function(cb) {{
        if (typeof cb === "string") recEval("setInterval", cb);
        recHost("timers", "call", "setInterval");
        return 1;
    }};
    global.clearTimeout = function() {{}};
    global.clearInterval = function() {{}};

    // 6. Pure JS atob/btoa fallback if missing.
    if (typeof global.atob !== "function") {{
        const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        global.btoa = function(str) {{
            const s = String(str);
            let out = "";
            for (let i = 0; i < s.length; i += 3) {{
                const a = s.charCodeAt(i) & 0xff;
                const b = i + 1 < s.length ? s.charCodeAt(i + 1) & 0xff : 0;
                const c = i + 2 < s.length ? s.charCodeAt(i + 2) & 0xff : 0;
                const n = (a << 16) | (b << 8) | c;
                out += B64[(n >> 18) & 63] + B64[(n >> 12) & 63]
                    + (i + 1 < s.length ? B64[(n >> 6) & 63] : "=")
                    + (i + 2 < s.length ? B64[n & 63] : "=");
            }}
            return out;
        }};
        global.atob = function(str) {{
            const s = String(str).replace(/[\t\n\f\r ]+/g, "").replace(/=+$/, "");
            let out = "";
            let buf = 0, bits = 0;
            for (let i = 0; i < s.length; i++) {{
                const idx = B64.indexOf(s[i]);
                if (idx < 0) continue;
                buf = (buf << 6) | idx;
                bits += 6;
                if (bits >= 8) {{
                    bits -= 8;
                    out += String.fromCharCode((buf >> bits) & 0xff);
                }}
            }}
            return out;
        }};
    }}

    // 7. Recording Proxy stubs for browser/Node/WebExtension host globals.
    function makeHostStub(root, path, overrides) {{
        const target = function() {{}};
        const handler = {{
            get(_t, prop) {{
                if (prop === Symbol.toPrimitive) {{
                    return function(hint) {{ return hint === "number" ? 0 : ""; }};
                }}
                if (prop === "toString" || prop === "valueOf") return function() {{ return ""; }};
                if (prop === "then") return undefined;
                if (overrides && Object.prototype.hasOwnProperty.call(overrides, prop)) {{
                    return overrides[prop];
                }}
                if (typeof prop === "symbol") return undefined;
                const key = String(prop);
                const next = path ? (path + "." + key) : key;
                recHost(root, "get", next);
                return makeHostStub(root, next, null);
            }},
            set(_t, prop, value) {{
                const key = String(prop);
                const next = path ? (path + "." + key) : key;
                recHost(root, "set", next);
                if (overrides) overrides[key] = value;
                return true;
            }},
            has(_t, prop) {{
                const key = String(prop);
                const next = path ? (path + "." + key) : key;
                recHost(root, "has", next);
                return true;
            }},
            apply(_t, _thisArg, _args) {{
                recHost(root, "call", path || root);
                return makeHostStub(root, (path || root) + "()", null);
            }},
            construct(_t, _args) {{
                recHost(root, "new", path || root);
                return makeHostStub(root, "new " + (path || root), null);
            }}
        }};
        return new Proxy(target, handler);
    }}

    for (const hostName of [
        "document", "navigator", "location", "screen", "history",
        "localStorage", "sessionStorage", "XMLHttpRequest", "fetch",
        "WebSocket", "chrome", "browser", "process", "require"
    ]) {{
        if (global[hostName] === undefined) {{
            global[hostName] = makeHostStub(hostName, "", null);
        }}
    }}

    const winOverrides = {{
        eval: global.eval,
        Function: global.Function,
        console: global.console,
        performance: global.performance,
        atob: global.atob,
        btoa: global.btoa,
        setTimeout: global.setTimeout,
        setInterval: global.setInterval,
        document: global.document,
        navigator: global.navigator,
        location: global.location,
        chrome: global.chrome,
        browser: global.browser,
        fetch: global.fetch,
        XMLHttpRequest: global.XMLHttpRequest,
        localStorage: global.localStorage,
        sessionStorage: global.sessionStorage,
    }};
    const winProxy = makeHostStub("window", "", winOverrides);
    winOverrides.window = winProxy;
    winOverrides.self = winProxy;
    if (global.window === undefined) global.window = winProxy;
    if (global.self === undefined) global.self = winProxy;
}})(globalThis);"#,
        max_alloc = max_alloc,
        exec_eval = exec_eval,
        epoch = config.fixed_epoch_millis,
    )
}

fn canonicalize_js_value(val: &JsValue, ctx: &mut Context) -> String {
    match val.variant() {
        JsVariant::Undefined => "undefined".to_owned(),
        JsVariant::Null => "null".to_owned(),
        JsVariant::Boolean(b) => b.to_string(),
        JsVariant::Integer32(i) => i.to_string(),
        JsVariant::Float64(f) => {
            if f.is_nan() {
                "NaN".to_owned()
            } else if f == 0.0 && f.is_sign_negative() {
                "-0".to_owned()
            } else if f.is_infinite() {
                if f.is_sign_negative() {
                    "-Infinity".to_owned()
                } else {
                    "Infinity".to_owned()
                }
            } else {
                crate::util::format_number(f)
            }
        }
        JsVariant::String(s) => format!("{:?}", s.to_std_string_escaped()),
        JsVariant::BigInt(b) => format!("{}n", b.to_string()),
        JsVariant::Symbol(_) => "[symbol]".to_owned(),
        JsVariant::Object(_) => match val.to_json(ctx) {
            Ok(Some(json_val)) => json_val.to_string(),
            _ => val
                .to_string(ctx)
                .map(|s| s.to_std_string_escaped())
                .unwrap_or_else(|_| "[object]".to_owned()),
        },
    }
}

fn is_limit_error(msg: &str) -> bool {
    msg.contains("SandboxAllocationLimit")
        || msg.contains("RuntimeLimitError")
        || msg.contains("iteration loops")
        || msg.contains("Maximum loop iterations")
        || msg.contains("loop iteration")
        || msg.contains("Recursion limit")
        || msg.contains("recursion limit")
        || msg.contains("Stack size")
        || msg.contains("stack size")
}

/// Evaluates `source` inside an isolated, deterministic, fuel/allocation-bounded `boa_engine` context.
pub(crate) fn run_sandboxed_eval(source: &str, config: &SandboxConfig) -> SandboxTrace {
    let clock = Rc::new(FixedClock::from_millis(config.fixed_epoch_millis));
    let Ok(mut ctx) = Context::builder().clock(clock).build() else {
        return SandboxTrace {
            exception: Some("SandboxInitError".to_owned()),
            hit_limit: true,
            ..SandboxTrace::default()
        };
    };

    {
        let limits = ctx.runtime_limits_mut();
        limits.set_loop_iteration_limit(config.max_loop_iterations);
        limits.set_recursion_limit(config.max_recursion);
        limits.set_stack_size_limit(config.max_stack_size);
        limits.set_backtrace_limit(16);
    }

    let collector = SharedCollector(Rc::new(RefCell::new(TraceCollector::new(config))));
    if let Err(err) = register_collectors(&mut ctx, &collector) {
        return SandboxTrace {
            exception: Some(err.to_string()),
            hit_limit: true,
            ..SandboxTrace::default()
        };
    }

    let prelude = build_bootstrap_prelude(config);
    if let Err(err) = ctx.eval(Source::from_bytes(prelude.as_bytes())) {
        return SandboxTrace {
            exception: Some(format!("SandboxPreludeError: {err}")),
            hit_limit: true,
            ..SandboxTrace::default()
        };
    }

    let eval_res = ctx.eval(Source::from_bytes(source.as_bytes()));
    let (return_value, exception, hit_limit) = match eval_res {
        Ok(val) => (canonicalize_js_value(&val, &mut ctx), None, false),
        Err(err) => {
            let msg = err.to_string();
            let hit = is_limit_error(&msg);
            ("undefined".to_owned(), Some(msg), hit)
        }
    };

    let collected = collector.0.borrow();
    SandboxTrace {
        return_value,
        exception,
        hit_limit,
        console_log: collected.console_log.clone(),
        eval_captures: collected.eval_captures.clone(),
        host_accesses: collected.host_accesses.clone(),
        pc_trace: collected.pc_trace.clone(),
        branch_trace: collected.branch_trace.clone(),
    }
}

/// Evaluates `source` in the sandbox and extracts deduplicated, syntactically valid
/// dynamic `eval`/`Function` payloads.
pub(crate) fn unpack_via_sandbox(
    source: &str,
    config: &SandboxConfig,
) -> Option<SandboxUnpackResult> {
    let trace = run_sandboxed_eval(source, config);
    if trace.eval_captures.is_empty() {
        return None;
    }

    let mut seen = BTreeSet::new();
    let mut payloads = Vec::new();
    for cap in &trace.eval_captures {
        let trimmed = cap.code.trim();
        if trimmed.is_empty() || !seen.insert(trimmed.to_owned()) {
            continue;
        }
        if crate::verify::snapshot(trimmed).parsed_ok {
            payloads.push(trimmed.to_owned());
        }
    }

    if payloads.is_empty() {
        return None;
    }

    let detail = format!(
        "captured {} valid dynamic payload(s) across {} sandbox eval hook(s) and {} host access(es)",
        payloads.len(),
        trace.eval_captures.len(),
        trace.host_accesses.len(),
    );
    Some(SandboxUnpackResult { payloads, detail })
}
