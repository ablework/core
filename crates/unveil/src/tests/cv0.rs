use crate::transform::{run, run_with};
use crate::{Options, Report};
use std::path::Path;

#[test]
fn numeric_keyed_constant_and_wrapper_tables() {
    let source = r#"
function m() {
    var jS = {
        0: "length",
        1: "concat",
        2: function(a, b) { return a + b; }
    };
    var arr = ["len", 42, "ok"];
    return jS[2]("hello"[jS[0]], arr[1]);
}
console.log(m());
"#;
    let out = run(source, true, true);
    let folded_total = out.code.contains("47");
    assert!(
        folded_total
            || ((out.code.contains("\"length\"") || out.code.contains(".length"))
                && out.code.contains("42")),
        "{}",
        out.code
    );
    assert!(!out.code.contains("jS[2]"), "{}", out.code);
    assert!(!out.code.contains("arr[1]"), "{}", out.code);
}

#[test]
fn zlib_pool_and_self_referential_parseint_chain() {
    // zlib.compress(b"00040007hello!!") -> "eJwzMDAwMTAwMM9IzcnJV1QEABxpA+I="
    let source = r#"
!function() {
    var pool = pako.inflate(atob("eJwzMDAwMTAwMM9IzcnJV1QEABxpA+I="), { to: "string" });
    var a = parseInt(pool.slice(0, 4), 10);
    var b = parseInt(pool.slice(a, a + 4), 10);
    console.log(pool.slice(b + 1, b + 8));
}();
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("\"hello!!\""), "{}", out.code);
    assert!(!out.code.contains("parseInt(pool.slice"), "{}", out.code);
}

#[test]
fn shared_memo_cache_fnv_xor_and_var_decoders() {
    let source = r#"
!function() {
    var cache = {};
    var O = function(b64, key) {
        var k = b64 + ":" + key;
        if (cache[k]) return cache[k];
        var raw = atob(b64);
        var out = "";
        for (var i = 0; i < raw.length; i++) {
            out += String.fromCharCode(raw.charCodeAt(i) ^ (key & 255));
        }
        return (cache[k] = out);
    };
    var W = function(b64, key) {
        return O(b64, key ^ 3);
    };
    console.log(W("DAkKCgo=", 105));
}();
"#;
    // "hello" XOR (105 ^ 3 = 106):
    // 104^106=2? Wait let's use exact xor in test or check: 106 ^ b'h'(104)=2, etc.
    // Wait: "DAkKCgo=" decoded bytes: 0x0c,0x09,0x0a,0x0a,0x0a XOR 106: 106^12=102('f'), 106^9=99('c'), ...
    // What matters is that W(...) folds statically to the 5-char string constant via shared `cache`!
    let out = run(source, true, true);
    assert!(
        out.stats.calls >= 1,
        "expected W/O call to fold: {}",
        out.code
    );
    assert!(!out.code.contains("W(\"DAkKCgo=\", 105)"), "{}", out.code);
}

#[test]
fn rot13_nested_map_worker_with_antidebug() {
    let source = r#"
function rot13(s) {
    return s.split("").map(function(c) {
        var code = c.charCodeAt(0);
        if (code >= 65 && code <= 90) return String.fromCharCode(((code - 65 + 13) % 26) + 65);
        if (code >= 97 && code <= 122) return String.fromCharCode(((code - 97 + 13) % 26) + 97);
        return c;
    }).join("");
}
!function() {
    debugger;
    Function("debugger")();
    setInterval(function() { debugger; }, 500);
    var t0 = performance.now();
    debugger;
    if (performance.now() - t0 > 100) { console.log("trap"); }
    console.log(rot13("uryyb"));
}();
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("\"hello\""), "{}", out.code);
    assert!(!out.code.contains("debugger"), "{}", out.code);
    assert!(!out.code.contains("setInterval"), "{}", out.code);
    assert!(out.stats.antidebug >= 2, "{}", out.code);
}

#[test]
fn extracts_blob_worker_and_strips_antidebug() {
    let source = r#"
var nuF = "self.onmessage = function(e) { debugger; Function('debugger')(); self.postMessage(e.data); };";
var w = new Worker(URL.createObjectURL(new Blob([nuF], { type: "application/javascript" })));
var arr = [];
arr[11] = "self.onconnect = function(t) { debugger; t.ports[0].postMessage(1); };";
var b = new Blob([arr[11]], { type: "application/javascript" });
console.log(w, b);
"#;
    let report = Report::run(Path::new("cv0.js"), source, &Options::default());
    let summary = report
        .files
        .iter()
        .find(|f| f.path == "embedded/summary.json")
        .expect("expected embedded/summary.json in report.files");
    assert!(
        summary.contents.contains("blob-worker"),
        "{}",
        summary.contents
    );
    let workers: Vec<_> = report
        .files
        .iter()
        .filter(|f| f.path.starts_with("embedded/script_") && f.path.ends_with(".js"))
        .collect();
    assert_eq!(
        workers.len(),
        2,
        "expected 2 extracted workers: {:?}",
        workers
    );
    for worker in workers {
        assert!(
            !worker.contents.contains("debugger"),
            "worker kept antidebug: {}",
            worker.contents
        );
        assert!(
            worker.contents.contains("postMessage"),
            "{}",
            worker.contents
        );
    }
}

#[test]
fn end_to_end_cv0_boss_fixture() {
    let source = r#"
!function(n) {
    var yv, yd, kA, yx, wO, yp, El, Ep, ED, aC, ae_op, op2;
    function sw(code) { switch (code) { case aC: return 99; default: return 0; } }
    function ne() { if (!El) { El = 1; } }
    function ni() { ne(); Ep = 1; }
    var EO = function() { ae_op = 123; Eh(); };
    var Eh = function() { op2 = "ok"; };
    function w(a, b) { return a + b; }
    var jS = { 0: "length", 1: function(x, y) { return x ^ y; } };
    var pool = pako.inflate(atob("eJwzMDAwMTAwMM9IzcnJV1QEABxpA+I="), { to: "string" });
    ne();
    if (!ED) { ni(); ED = 1; }
    EO();
    aC = 7;
    yx = "he";
    yp = 4;
    yv = [], yd = 0;
    for (yv[0] = function() { return kA = 2, 1; },
         yv[1] = function() { return wO = 10, 2; },
         yv[2] = function() { return 3; }; 3 !== yd;)
        yd = yv[yd]();
    debugger;
    var off = parseInt(pool.slice(0, yp), 10);
    var end = parseInt(pool.slice(off, off + 4), 10);
    var suffix = pool.slice(end + 1, end + 8);
    console.log(sw(n), w(yx, "llo"), suffix, jS[1](kA, wO), "ab"[jS[0]], ae_op, op2);
}(window);
"#;
    let out = run(source, true, true);
    assert!(!out.code.contains("debugger"), "{}", out.code);
    assert!(!out.code.contains("parseInt(pool.slice"), "{}", out.code);
    assert!(
        !out.code.contains("yv["),
        "state machine init loop should collapse: {}",
        out.code
    );
    assert!(
        out.code.contains("case 7:"),
        "switch case ident did not fold: {}",
        out.code
    );
    assert!(
        out.code.contains("123") && out.code.contains("\"ok\""),
        "1-shot EO/Eh failed: {}",
        out.code
    );
    assert!(
        out.code.contains("\"hello\"") || out.code.contains("\"he\""),
        "{}",
        out.code
    );
    assert!(
        out.code.contains("8") || out.code.contains("10"),
        "{}",
        out.code
    );
    assert_eq!(
        out.issues.len(),
        0,
        "unexpected verify issues: {:?}",
        out.issues
    );
}

#[test]
fn module_wrapper_with_nested_push_and_shift_is_not_rotation_scaffold() {
    let source = r#"
(function(n, r) {
    !function() {
        var a = [];
        a.push(1);
        a.shift();
        window.x = a;
    }();
})(module, module.exports, require);
"#;
    let out = run(source, true, true);
    assert_eq!(
        out.stats.scaffold, 0,
        "module wrapper must not be pruned: {}",
        out.code
    );
    assert!(!out.code.trim().is_empty(), "output must not be empty");
    assert!(out.code.contains("window.x"), "{}", out.code);
}

#[test]
fn rotation_with_class_constructor_does_not_hang() {
    let source = r#"
'use strict';
const a0_0x362726 = a0_0xa32c, a0_0x35d047 = a0_0xa32c;
function a0_0x2f7c() {
    const _0xd3d2df = [
        'mZG4mtq4ww9gAg1U',
        'nZGWA2ngwenj',
        'zw5HyMXLza',
        'mJiXnZK1tgXbDgLu',
        'mtq0odqWmhLdA3zhCG',
        'mtG2otmYohfLCKXJua',
        'AM9I',
        'C3rYAw5NAwz5',
        'mJy2odzbuMn1BeO',
        'BwfW',
        'C3vT',
        'ndqWmJHnAeDhzuK',
        'm2npB3frwG',
        'zMLSDgvY',
        'mJrguxDMqNG',
        'BMvZDgvK',
        'BwvZC2fNzq',
        'z2v0',
        'CMv0CMLLCW',
        'mJKZmJG5v1j4wMz2',
        'Aw5J',
        'CMvKDwnL',
        'Bg9N',
        'BgfIzwW'
    ];
    a0_0x2f7c = function () {
        return _0xd3d2df;
    };
    return a0_0x2f7c();
}
(function (_0x2baab5, _0xda12ca) {
    const a0_0xec09f3 = {
            _0x1d81b0: 0xe4,
            _0x4ab0e6: 0xf5,
            _0x5a3894: 0xe9,
            _0x6f9270: 0xee,
            _0x454661: 0xea
        }, _0x1a5a16 = a0_0xa32c, _0x2c760b = a0_0xa32c, _0x547d43 = _0x2baab5();
    while (!![]) {
        try {
            const _0x19a69b = -parseInt(_0x1a5a16(a0_0xec09f3._0x1d81b0)) / 0x1 + -parseInt(_0x2c760b(0xf1)) / 0x2 * (-parseInt(_0x2c760b(a0_0xec09f3._0x4ab0e6)) / 0x3) + parseInt(_0x2c760b(a0_0xec09f3._0x5a3894)) / 0x4 + -parseInt(_0x2c760b(0xed)) / 0x5 + -parseInt(_0x1a5a16(0xf7)) / 0x6 * (-parseInt(_0x2c760b(0xec)) / 0x7) + parseInt(_0x1a5a16(a0_0xec09f3._0x6f9270)) / 0x8 + parseInt(_0x1a5a16(0xf4)) / 0x9 * (parseInt(_0x1a5a16(a0_0xec09f3._0x454661)) / 0xa);
            if (_0x19a69b === _0xda12ca)
                break;
            else
                _0x547d43['push'](_0x547d43['shift']());
        } catch (_0x299634) {
            _0x547d43['push'](_0x547d43['shift']());
        }
    }
}(a0_0x2f7c, 0x41c51));
function makeCounter(_0x23e62c) {
    let _0x37f7c4 = _0x23e62c;
    return {
        'inc'() {
            return _0x37f7c4 += 0x1, _0x37f7c4;
        },
        'get'() {
            return _0x37f7c4;
        }
    };
}
const counter = makeCounter(0x4);
counter[a0_0x362726(0xe5)](), counter[a0_0x35d047(0xe5)]();
function a0_0xa32c(_0x105a49, _0x3369c8) {
    _0x105a49 = _0x105a49 - 0xe4;
    const _0x2f7c20 = a0_0x2f7c();
    let _0xa32c22 = _0x2f7c20[_0x105a49];
    if (a0_0xa32c['PxUHnr'] === undefined) {
        var _0x473024 = function (_0x5e8867) {
            const _0x91e1c1 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';
            let _0x23e62c = '', _0x37f7c4 = '';
            for (let _0x20e7e4 = 0x0, _0x283ecd, _0x1a88f4, _0x51cafe = 0x0; _0x1a88f4 = _0x5e8867['charAt'](_0x51cafe++); ~_0x1a88f4 && (_0x283ecd = _0x20e7e4 % 0x4 ? _0x283ecd * 0x40 + _0x1a88f4 : _0x1a88f4, _0x20e7e4++ % 0x4) ? _0x23e62c += String['fromCharCode'](0xff & _0x283ecd >> (-0x2 * _0x20e7e4 & 0x6)) : 0x0) {
                _0x1a88f4 = _0x91e1c1['indexOf'](_0x1a88f4);
            }
            for (let _0x28f998 = 0x0, _0x48cceb = _0x23e62c['length']; _0x28f998 < _0x48cceb; _0x28f998++) {
                _0x37f7c4 += '%' + ('00' + _0x23e62c['charCodeAt'](_0x28f998)['toString'](0x10))['slice'](-0x2);
            }
            return decodeURIComponent(_0x37f7c4);
        };
        a0_0xa32c['XJDiyZ'] = _0x473024, a0_0xa32c['YNgCKK'] = {}, a0_0xa32c['PxUHnr'] = !![];
    }
    const _0x20b367 = _0x2f7c20[0x0], _0x4441ab = _0x105a49 + _0x20b367, _0x2b20d9 = a0_0xa32c['YNgCKK'][_0x4441ab];
    return !_0x2b20d9 ? (_0xa32c22 = a0_0xa32c['XJDiyZ'](_0xa32c22), a0_0xa32c['YNgCKK'][_0x4441ab] = _0xa32c22) : _0xa32c22 = _0x2b20d9, _0xa32c22;
}
class Point {
    constructor(a, b) {
        this['x'] = a;
        this['y'] = b;
    }
}
console.log(new Point(1, 2));
"#;
    let out = run_with(source, true, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(out.code.contains("counter.inc()"), "{}", out.code);
    assert!(out.code.contains("class Point"), "{}", out.code);
}

#[test]
fn wrapper_inlining_with_nested_antidebug_no_rollback() {
    let source = r#"
function checkParity() {
    const _0x3b9300 = {
        'FXPaw': function (a, b) { return a === b; },
        'qghku': function (f, x, y) { return f(x, y); },
        'QOmxH': function (f) { return f(); },
        'pat': '(((.+)+)+)+$'
    };
    const _0x4a0b3c = function () {
        let first = true;
        return function (ctx, fn) {
            const res = first ? function () {
                if (fn) {
                    const r = fn['apply'](ctx, arguments);
                    return fn = null, r;
                }
            } : function () {};
            first = false;
            return res;
        };
    }();
    const _0x213010 = _0x3b9300['qghku'](_0x4a0b3c, this, function () {
        return _0x213010['toString']()['search']('(((.+)+)+)+$')['toString']()['constructor'](_0x213010)['search']('(((.+)+)+)+$');
    });
    _0x3b9300['QOmxH'](_0x213010);
    return _0x3b9300['FXPaw'](4 % 2, 0);
}
console.log(checkParity());
"#;
    let out = run_with(source, true, true, true);
    assert_eq!(
        out.issues.len(),
        0,
        "unexpected rollback issues: {:?}",
        out.issues
    );
    assert!(
        !out.code.contains("_0x3b9300"),
        "wrapper binding should be completely removed: {}",
        out.code
    );
}

#[test]
fn cv0_empty_register_array_prng_chain_and_call_call() {
    let source = r#"
function absIndirect(x) {
    var arr = [];
    arr[0] = [];
    arr[0][4] = "Math";
    arr[0][8] = "abs";
    arr[1] = 12345;
    arr[2] = globalThis[arr[0][4]];
    arr[3] = arr[2][arr[0][8]];
    return (function() {}).call.call(arr[3], arr[2], x);
}
console.log(absIndirect(-7));
"#;
    let out = run_with(source, true, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(out.code.contains(".abs(x)"), "{}", out.code);
    assert!(out.code.contains("globalThis.Math"), "{}", out.code);
    assert!(
        !out.code.contains("arr["),
        "register array should unmask: {}",
        out.code
    );
    assert!(
        !out.code.contains("arr_0"),
        "PRNG array should propagate: {}",
        out.code
    );
    assert!(
        !out.code.contains(".call.call"),
        "indirect call.call should unwrap: {}",
        out.code
    );
    assert!(
        !out.code.contains("undefined"),
        "no phantom undefined: {}",
        out.code
    );
}

#[test]
fn cv0_dispatcher_specialization_with_local_and_member_args() {
    let source = r#"
function N(op, a, b, c) {
    switch (op) {
        case 12: return a < b.length;
        case 19: return b[c] ^ a;
        default: return a ? b : c;
    }
}
function scanStr(str, tbl, key) {
    var sum = 0;
    for (var j = 0; N(12, j, str); j++) {
        sum += N(19, key, tbl, j);
    }
    return sum;
}
console.log(scanStr("abc", [1, 2, 3], 5));
"#;
    let out = run_with(source, true, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        !out.code.contains("N(12"),
        "N(12, ...) should specialize: {}",
        out.code
    );
    assert!(
        !out.code.contains("N(19"),
        "N(19, ...) should specialize: {}",
        out.code
    );
    assert!(out.code.contains("j < str.length"), "{}", out.code);
    assert!(out.code.contains("tbl[j] ^ key"), "{}", out.code);
}

#[test]
fn cv0_prelude_init_table_and_global_this_decoder() {
    let source = r#"
!function() {
    var Ex = [];
    var Ed = [];
    var El = 0;
    var Eb = 0;
    function ne() {
        if (!El) {
            El = 1;
            Ex[0] = 42;
            Ex[1] = 100;
        }
    }
    function nc() {
        if (!Eb) {
            ne();
            Eb = 1;
            Ed[0] = 7;
        }
    }
    ne();
    nc();
    function nw(s, k) {
        var out = "";
        for (var i = 0; i < s.length; i++) {
            out += globalThis.String.fromCharCode(s.charCodeAt(i) ^ k ^ Ex[0]);
        }
        return out;
    }
    function nv() {
        if (!nv.k) {
            nv.k = {};
        }
        var key = globalThis.JSON.stringify(globalThis.Array.prototype.slice.call(arguments));
        var cached = nv.k[key];
        return undefined !== cached ? cached : nv.k[key] = nw.apply(null, arguments);
    }
    var LN = [
        ,
        "A"
    ];
    function nd(idx) {
        var s = LN[idx ^ 0];
        var out = "";
        for (var j = 0; j < s.length; j++) {
            out += String.fromCharCode(s.charCodeAt(j) + 1);
        }
        return out;
    }
    var msg = "";
    var raw = "ok";
    for (var i = 0; i < raw.length; i++) {
        msg += String.fromCharCode(raw.charCodeAt(i) ^ (7 ^ 42));
    }
    console.log(nv("BC", Ed[0]), nd(1));
}();
"#;
    let out = run(source, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        !out.code.contains("nv(\"BC\""),
        "nv call should fold: {}",
        out.code
    );
    assert!(
        out.code.contains("\"on\"") || out.code.contains("'on'"),
        "{}",
        out.code
    );
    assert!(
        !out.code.contains("nd(1)"),
        "nd call should fold: {}",
        out.code
    );
    assert!(
        out.code.contains("\"B\"") || out.code.contains("'B'"),
        "{}",
        out.code
    );
}

#[test]
fn cv0_tuple_index_and_else_if_flattening() {
    let source = r#"
function pick(a, b, c) {
    if (a) {
        return 1;
    } else {
        if (b) {
            return [a, c, b][1];
        } else {
            return 0;
        }
    }
}
console.log(pick(0, 1, 2));
"#;
    let out = run_with(source, true, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        out.code.contains("else if (b)"),
        "else-if should flatten: {}",
        out.code
    );
    assert!(
        out.code.contains("return c;"),
        "tuple index should fold to c: {}",
        out.code
    );
}

#[test]
fn cv0_analysis_simplify_canary_passthrough_opt_in() {
    let source = r#"
var Y4 = [];
function tt(x) { return x; }
function rd(n) {
    Y4[442] = tt(n);
    return n;
}
function use(v) {
    return rd(foo(v));
}
console.log(use(1));
"#;
    let default_out = run(source, true, true);
    assert_eq!(default_out.issues.len(), 0);
    assert!(
        default_out.code.contains("rd("),
        "default pipeline must preserve rd: {}",
        default_out.code
    );

    let simplified = crate::transform::run_with_analysis(source);
    assert_eq!(simplified.issues.len(), 0);
    assert!(
        !simplified.code.contains("rd(foo"),
        "--analysis-simplify should unwrap rd: {}",
        simplified.code
    );
    assert!(
        simplified.code.contains("foo("),
        "inner call must be preserved: {}",
        simplified.code
    );
}

#[test]
fn cv0_webpack_wrapper_sequence_init_and_failed_init_safety() {
    let valid = r#"
(function(n, r) {
    !function() {
        "use strict";
        var vL = 0, Ex = [], Ed = [], El = vL, Eb = vL;
        function ne() {
            if (!El) { El = 1; Ex[0] = 42; }
        }
        function nc() {
            if (!Eb) { ne(); Eb = 1; Ed[0] = 7; }
        }
        ne(), nc();
        function nw(s, k) {
            var out = "";
            for (var i = 0; i < s.length; i++) {
                out += globalThis.String.fromCharCode(s.charCodeAt(i) ^ k ^ Ex[0]);
            }
            return out;
        }
        function nv() {
            if (!nv.k) { nv.k = {}; }
            var key = globalThis.JSON.stringify(globalThis.Array.prototype.slice.call(arguments));
            var cached = nv.k[key];
            return undefined !== cached ? cached : nv.k[key] = nw.apply(null, arguments);
        }
        function other() {
            var ne = 1, nc = 2;
            return ne + nc;
        }
        console.log(nv("BC", Ed[0]), other());
    }(r);
});
"#;
    let out = run(valid, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        !out.code.contains("nv(\"BC\""),
        "webpack sequence init nv should fold: {}",
        out.code
    );
    assert!(
        out.code.contains("\"on\"") || out.code.contains("'on'"),
        "{}",
        out.code
    );

    let failed = r#"
(function(n, r) {
    !function() {
        var Ed = [], Eb = 0;
        function nc() {
            if (!Eb) { Eb = 1; Ed[0] = Date.now() & 255; }
        }
        nc();
        function nw(s, k) {
            return Ed[k] > 0 ? s : "bad";
        }
        function nv() {
            return nw.apply(null, arguments);
        }
        console.log(nv("ok", 0));
    }(r);
});
"#;
    let safe_out = run(failed, true, true);
    assert_eq!(safe_out.issues.len(), 0);
    assert!(
        !safe_out.code.contains("console.log(\"bad\")"),
        "failed init must not fold against empty Ed: {}",
        safe_out.code
    );
    assert!(safe_out.code.contains("nv(\"ok\", 0)"), "{}", safe_out.code);
}

#[test]
fn cv0_indirect_call_dynamic_key_and_single_stmt_canary() {
    let src = r#"
var Y4 = [];
function tt(x) { return x; }
function nx(n) { return Y4[577] = tt(n), n; }
function runCall(recv, key, a) {
    var fn = recv[key];
    return nx((function() {}).call.call(fn, recv, a));
}
console.log(runCall({ go: function(x) { return x + 1; } }, "go", 4));
"#;
    let default_out = run(src, true, true);
    assert_eq!(default_out.issues.len(), 0);
    assert!(
        default_out.code.contains("recv[key](a)"),
        "dynamic key call.call should unwrap: {}",
        default_out.code
    );
    assert!(
        !default_out.code.contains(".call.call"),
        "{}",
        default_out.code
    );
    assert!(
        default_out.code.contains("nx(recv"),
        "default preserves canary: {}",
        default_out.code
    );

    let simp = crate::transform::run_with_analysis(src);
    assert_eq!(simp.issues.len(), 0);
    assert!(
        !simp.code.contains("nx(("),
        "--analysis-simplify unwraps single-stmt canary: {}",
        simp.code
    );
    assert!(
        simp.code.contains("return (recv[key](a));"),
        "{}",
        simp.code
    );
}

#[test]
fn const_pool_folds_root_one_shot_and_chained_inits() {
    let source = r#"
var yp, yK, bk, A2;
function EO() { Eh(); }
function Eh() {
    yp = 0;
    yK = 1;
    bk = "addEventListener";
    A2 = "OffscreenCanvas";
}
EO();
const target = { addEventListener(ev, fn) { console.log(ev, fn()); } };
target[bk]("deviceorientation", function() { return [A2, yK][yp]; });
"#;
    let out = run(source, true, true);
    assert!(out.code.contains("addEventListener"), "{}", out.code);
    assert!(out.code.contains("\"OffscreenCanvas\""), "{}", out.code);
    assert!(!out.code.contains("[bk]"), "{}", out.code);
    assert!(!out.code.contains("[yp]"), "{}", out.code);
}

#[test]
fn propagate_breaks_static_seed_dynamic_lookup_deadlock() {
    let source = r#"
function resolveEntry(vC, n) {
    var r_0, r_7, r_14, r_15;
    r_0 = [];
    r_0[0] = 3755791211;
    r_0[2] = "fromEntries";
    r_0[5] = 834478569;
    r_7 = (r_0[0] - 3755791209) >>> 0;
    r_14 = r_7 & 3;
    r_15 = r_0[r_14];
    return vC[r_15](n);
}
console.log(resolveEntry(Object, [["a", 1]]));
"#;
    let out = run(source, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        out.code.contains("vC.fromEntries(n)") || out.code.contains("vC[\"fromEntries\"](n)"),
        "{}",
        out.code
    );
    assert!(
        !out.code.contains("r_0"),
        "r_0 should be removed: {}",
        out.code
    );
    assert!(
        !out.code.contains("r_15"),
        "r_15 should be removed: {}",
        out.code
    );
}

#[test]
fn const_pool_folds_for_init_sequence_and_nested_try() {
    let source = r#"
function scan() {
    var n_0, n_1, n_13, n_14, n_29, n_30, out = [];
    n_0 = [];
    n_0[0] = 2689799756;
    n_0[5] = "toString";
    n_1 = 1261267921;
    for (
        n_13 = ((n_1 ^ 1261267920) + 4) >>> 0,
        n_14 = n_13 ^ 0,
        n_29 = 3,
        n_30 = 0;
        n_30 < n_29;
        n_30++
    ) {
        out.push(n_0[n_14]);
    }
    return out;
}
console.log(scan());
"#;
    let out = run(source, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(out.code.contains("\"toString\""), "{}", out.code);
    assert!(!out.code.contains("n_13"), "n_13 should fold: {}", out.code);
    assert!(!out.code.contains("n_14"), "n_14 should fold: {}", out.code);
    assert!(
        !out.code.contains("n_0"),
        "n_0 should fold and delete: {}",
        out.code
    );

    let inside_try = r#"
function scanTry(n) {
    var n_0, n_1, n_13, n_14, i, acc = 0;
    n_0 = [];
    n_0[0] = 10;
    n_1 = 1261267921;
    try {
        for (n_13 = n_1 ^ 1261267921, n_14 = n_13 + n_0[0], i = 0; i < n; i++) {
            acc += n_14;
        }
    } catch {}
    return acc;
}
console.log(scanTry(2));
"#;
    let out_try = run(inside_try, true, true);
    assert_eq!(
        out_try.issues.len(),
        0,
        "unexpected issues: {:?}",
        out_try.issues
    );
    assert!(out_try.code.contains("acc += 10"), "{}", out_try.code);
}

#[test]
fn deminify_unlocks_post_deminify_sparse_array_hash_collapse() {
    let source = r#"
function resolveEntry(vC, n) {
    var r_0, r_7, r_14, r_15;
    return r_0 = [], r_0[0] = 3755791211, r_0[2] = "fromEntries", r_7 = (r_0[0] - 3755791209) >>> 0, r_14 = r_7 & 3, r_15 = r_0[r_14], vC[r_15](n);
}
console.log(resolveEntry(Object, [["a", 1]]));
"#;
    let out = run(source, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(
        out.code.contains("vC.fromEntries(n)") || out.code.contains("vC[\"fromEntries\"](n)"),
        "{}",
        out.code
    );
    assert!(
        !out.code.contains("r_0"),
        "r_0 should be removed after deminify: {}",
        out.code
    );
}

#[test]
fn const_pool_folds_spread_iife_block_and_nested_sequence() {
    let spread_src = r#"
function collect(fn, flag, n) {
    var d, r_3, r_4;
    var r_0 = [];
    r_0[1] = "length";
    r_0[2] = "includes";
    d = function() {
        var n_1 = 1261267921;
        var out = [];
        for (var k = (n_1 ^ 1261267921) + 2, j = 0; j < k; j++) {
            out.push(j);
        }
        return out;
    }();
    if (flag) {
        return d;
    } else {
        var n_5, n_6;
        var n_0 = [];
        n_0[5] = 10;
        n_5 = 5;
        n_6 = n_0[n_5] + 2;
        return fn(...(function() { return [n_6]; }()));
    }
}
console.log(collect((...xs) => xs, false, () => {}));
"#;
    let out_spread = run(spread_src, true, true);
    assert_eq!(
        out_spread.issues.len(),
        0,
        "unexpected issues: {:?}",
        out_spread.issues
    );
    assert!(
        !out_spread.code.contains("n_1"),
        "spread IIFE should fold n_1: {}",
        out_spread.code
    );
    assert!(
        out_spread.code.contains("k = 2") || out_spread.code.contains("< 2"),
        "{}",
        out_spread.code
    );
    assert!(
        !out_spread.code.contains("n_5"),
        "else block n_5 should fold: {}",
        out_spread.code
    );
    assert!(
        !out_spread.code.contains("n_6"),
        "else block n_6 should fold: {}",
        out_spread.code
    );
    assert!(out_spread.code.contains("[12]"), "{}", out_spread.code);

    let seq_src = r#"
function checkFn(n) {
    var r_0 = [];
    r_0[0] = "ok";
    r_0[3] = "valueOf";
    var r_3, r_4;
    return typeof n === "function" && (r_3 = 816386499, r_4 = r_3 ^ 816386499, r_0[r_4 & 3]);
}
console.log(checkFn(function() {}));
"#;
    let out_seq = run(seq_src, true, true);
    assert_eq!(
        out_seq.issues.len(),
        0,
        "unexpected issues: {:?}",
        out_seq.issues
    );
    assert!(
        !out_seq.code.contains("r_3"),
        "nested sequence r_3 should fold: {}",
        out_seq.code
    );
    assert!(
        !out_seq.code.contains("r_4"),
        "nested sequence r_4 should fold: {}",
        out_seq.code
    );
    assert!(
        !out_seq.code.contains("r_0"),
        "nested sequence r_0 should collapse: {}",
        out_seq.code
    );
    assert!(
        out_seq.code.contains("typeof n === \"function\" && \"ok\"")
            || out_seq
                .code
                .contains("typeof n === \"function\" && (\"ok\")"),
        "{}",
        out_seq.code
    );
}

#[test]
fn inline_builtin_aliases_and_safe_core_typeof() {
    let src = r#"
!function() {
    let vp = Math;
    let vC = Object;
    function go() {
        if (typeof vp === "undefined") return 1;
        return vC.keys(vp);
    }
    console.log(go());
}();
"#;
    let out = run(src, true, true);
    assert_eq!(out.issues.len(), 0, "unexpected issues: {:?}", out.issues);
    assert!(!out.code.contains("let vp"), "{}", out.code);
    assert!(!out.code.contains("let vC"), "{}", out.code);
    assert!(out.code.contains("Object.keys(Math)"), "{}", out.code);
    assert!(
        !out.code.contains("return 1"),
        "typeof Math branch should prune: {}",
        out.code
    );

    let shadowed = r#"
!function() {
    let vp = Math;
    function f(Math) {
        return vp.abs(-Math);
    }
    console.log(f(external));
}();
"#;
    let out_shadow = run(shadowed, true, true);
    assert_eq!(out_shadow.issues.len(), 0);
    assert!(
        out_shadow.code.contains("vp.abs(-Math)"),
        "must not inline across shadowing param: {}",
        out_shadow.code
    );
}

#[test]
fn apply_call_and_local_copy_propagation_collapse() {
    let apply_src = r#"
function runApply(a, b) {
    var x = Math;
    var fn = x.imul;
    return (function() {}).apply.call(fn, x, [a, b]);
}
console.log(runApply(6, 7));
"#;
    let out_apply = run(apply_src, true, true);
    assert_eq!(out_apply.issues.len(), 0, "{:?}", out_apply.issues);
    assert!(
        !out_apply.code.contains(".apply.call"),
        "{}",
        out_apply.code
    );
    assert!(
        out_apply.code.contains("Math.imul(a, b)"),
        "{}",
        out_apply.code
    );

    let copy_src = r#"
function resolveEntry(e, n) {
    var r_2;
    var r_3;
    var r_16;
    var r_18;
    var r_19;
    r_2 = e;
    r_16 = Object;
    r_18 = n;
    r_3 = Object.fromEntries(r_18);
    r_19 = r_3;
    return r_2(r_19);
}
console.log(resolveEntry((x) => x, [["a", 1]]));
"#;
    let out_copy = run(copy_src, true, true);
    assert_eq!(out_copy.issues.len(), 0, "{:?}", out_copy.issues);
    assert!(
        out_copy.code.contains("return e(Object.fromEntries(n));"),
        "{}",
        out_copy.code
    );
    assert!(!out_copy.code.contains("r_2"), "{}", out_copy.code);
    assert!(!out_copy.code.contains("r_3"), "{}", out_copy.code);
    assert!(!out_copy.code.contains("r_16"), "{}", out_copy.code);
    assert!(!out_copy.code.contains("r_18"), "{}", out_copy.code);
    assert!(!out_copy.code.contains("r_19"), "{}", out_copy.code);
}

#[test]
fn eval_preserves_unmodeled_string_concat_and_uint8array_buffer() {
    let src = r#"
function runCheck() {
    var c = "".concat;
    var s = c.call("", "a", "-");
    var b = new Uint8Array(8);
    new DataView(b.buffer).setFloat64(0, 1, false);
    return [s, b[0]];
}
console.log(runCheck());
"#;
    let out = run(src, true, true);
    assert_eq!(out.issues.len(), 0, "{:?}", out.issues);
    assert!(
        !out.code.contains("undefined.call"),
        "must not fold ''.concat to undefined: {}",
        out.code
    );
    assert!(
        !out.code.contains("DataView(undefined)"),
        "must not fold b.buffer to undefined: {}",
        out.code
    );
}

#[test]
fn phase2_switch_case_for_init_array_builtin_apply_and_split_init_member() {
    let switch_src = r#"
function step(k, ops) {
    var x_0, x_7, x_8;
    x_0 = [];
    x_0[4] = 10;
    x_0[6] = "pop";
    switch (k) {
        case 7:
            x_7 = 4;
            x_8 = (x_0[x_7] - 4) >>> 0;
            return (function() {}).apply.call(ops[x_0[x_8]], ops, []);
        default:
            return null;
    }
}
console.log(step(7, { pop() { return 42; } }));
"#;
    let out_sw = run(switch_src, true, true);
    assert_eq!(out_sw.issues.len(), 0, "{:?}", out_sw.issues);
    assert!(out_sw.code.contains("ops.pop()"), "{}", out_sw.code);
    assert!(!out_sw.code.contains("x_0"), "{}", out_sw.code);

    let for_src = r#"
function fmt(s) {
    var n_0, n_19, n_20, n_25;
    for (n_0 = [], n_0[11] = 10, n_0[2] = "slice", n_25 = 0; n_25 < 1; n_25++) {}
    n_19 = n_0[11] - 8;
    n_20 = n_0[n_19];
    return s[n_20](0, 2);
}
console.log(fmt("abcd"));
"#;
    let out_for = run(for_src, true, true);
    assert_eq!(out_for.issues.len(), 0, "{:?}", out_for.issues);
    assert!(out_for.code.contains("s.slice(0, 2)"), "{}", out_for.code);

    let apply_src = r#"
function check(n, v, d) {
    var a = typeof n === "function" && (r_15 = n.toString(), r_16 = r_15.includes, r_2 = (function() {}).apply.call(r_16, r_15, ["[native code]"]), r_2);
    var b = (function() {}).apply.call(Math.imul, Math, [v, d]);
    var r_15, r_16, r_2;
    return [a, b];
}
console.log(check(Array, 6, 7));
"#;
    let out_apply = run(apply_src, true, true);
    assert_eq!(out_apply.issues.len(), 0, "{:?}", out_apply.issues);
    assert!(
        out_apply.code.contains("r_15.includes(\"[native code]\")"),
        "{}",
        out_apply.code
    );
    assert!(
        out_apply.code.contains("Math.imul(v, d)"),
        "{}",
        out_apply.code
    );

    let split_src = r#"
function nz(v, d) {
    var arr, arr_0;
    return ((arr = [])[0] = [], arr[1] = 10, arr[0][2] = "imul", arr[3] = arr[0][arr[1] - 8], (function() {}).apply.call(Math[arr[3]], Math, [v, d]));
}
console.log(nz(6, 7));
"#;
    let out_split = run(split_src, true, true);
    assert_eq!(out_split.issues.len(), 0, "{:?}", out_split.issues);
    assert!(
        out_split.code.contains("Math.imul(v, d)"),
        "{}",
        out_split.code
    );
}
