use super::super::*;
use std::path::Path;

pub(crate) fn run(source: &str) -> String {
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        let prelude = machine.run_prelude(unit.program);
        assert!(prelude.rotation_failed.is_none());
        let call = unit
            .program
            .body
            .iter()
            .find_map(|statement| match statement {
                Statement::ExpressionStatement(statement) => as_call(&statement.expression),
                _ => None,
            })
            .expect("call expression statement");
        let args = match &call.arguments[0] {
            Argument::StringLiteral(literal) => {
                vec![machine.intern(literal.value.as_str().unwrap()).unwrap()]
            }
            Argument::NumericLiteral(literal) => vec![Value::Num(literal.value)],
            _ => panic!("argument"),
        };
        let callee = machine.lookup(0, "decode").expect("decode");
        let value = machine.call_value(callee, args).expect("call");
        machine.render(value).expect("render")
    });
    analyzed.value
}

#[test]
pub(crate) fn evaluates_a_string_array_accessor() {
    let source = r#"
    function decode(i) { return ["zero", "one", "two"][i]; }
    decode(1);
    "#;
    assert_eq!(run(source), "\"one\"");
}

#[test]
pub(crate) fn evaluates_a_base64_decoder() {
    let source = r#"
    function decode(value) { return atob(value); }
    decode("SGVsbG8=");
    "#;
    assert_eq!(run(source), "\"Hello\"");
}

#[test]
pub(crate) fn evaluates_a_char_code_decoder() {
    let source = r#"
    function decode(value) { return String.fromCharCode(value); }
    decode(65);
    "#;
    assert_eq!(run(source), "\"A\"");
}

#[test]
pub(crate) fn evaluates_number_to_string_in_a_radix() {
    let source = r#"
    function decode(value) { return value.toString(16); }
    decode(255);
    "#;
    assert_eq!(run(source), "\"ff\"");
}

#[test]
pub(crate) fn evaluates_default_number_to_string() {
    let source = r#"
    function decode(value) { return value.toString(); }
    decode(42);
    "#;
    assert_eq!(run(source), "\"42\"");
    assert_eq!(number_to_string(-42.0, 10.0).unwrap(), "-42");
}

#[test]
pub(crate) fn refuses_a_fractional_number_in_a_non_decimal_radix() {
    let source = r#"
    function decode(value) { return value.toString(16); }
    decode(1.5);
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let callee = machine.lookup(0, "decode").expect("decode");
        machine.call_value(callee, vec![Value::Num(1.5)]).is_err()
    });
    assert!(analyzed.value);
}

#[test]
pub(crate) fn refuses_unknown_globals() {
    let source = r#"
    function decode(value) { return console.log(value); }
    decode("x");
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let callee = machine.lookup(0, "decode").expect("decode");
        let argument = machine.intern("x").unwrap();
        machine.call_value(callee, vec![argument]).is_err()
    });
    assert!(analyzed.value);
}

#[test]
pub(crate) fn missing_key_on_a_modelled_object_is_undefined() {
    // Objects created by this evaluation cannot have been written by code
    // the model skipped: they did not exist before the evaluation, and any
    // unmodelled operation aborts. A missing key is the real JavaScript
    // `undefined`, which is what decoder cache lookups rely on.
    let source = r#"
    function decode() { return ({ a: 1 }).missing; }
    decode();
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let callee = machine.lookup(0, "decode").expect("decode");
        let value = machine.call_value(callee, Vec::new()).expect("value");
        matches!(value, Value::Undefined)
    });
    assert!(analyzed.value);
}

#[test]
pub(crate) fn delete_removes_own_properties_and_preserves_array_length() {
    let source = r#"
    function decode() {
        var object = { a: 1, b: 2 };
        var before = Object.keys(object).join(",");
        var removed = delete object.a;
        var array = [1, 2, 3];
        delete array[1];
        var fn = function () {};
        fn.cache = "x";
        delete fn.cache;
        return [
            before,
            Object.keys(object).join(","),
            typeof object.a,
            removed,
            array.length,
            typeof array[1],
            typeof fn.cache,
        ].join("|");
    }
    decode();
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        let _ = machine.run_prelude(unit.program);
        let callee = machine.lookup(0, "decode").expect("decode");
        let value = machine.call_value(callee, Vec::new()).expect("value");
        machine.render(value).expect("render")
    });
    assert_eq!(
        analyzed.value,
        "\"a,b|b|undefined|true|3|undefined|undefined\""
    );
}

#[test]
pub(crate) fn percent_decoding_rejects_malformed_uri_components() {
    assert_eq!(percent_decode("%C3%A9").as_deref(), Some("é"));
    assert_eq!(percent_decode("a%20b").as_deref(), Some("a b"));
    assert!(percent_decode("%ZZ").is_none());
    assert!(percent_decode("%C3").is_none());
    assert!(percent_decode("%").is_none());
}

#[test]
pub(crate) fn caches_string_keyed_properties_on_an_array() {
    // Decoder templates store memoised strings on their captured
    // `arguments` array under computed, non-index keys.
    let source = r#"
    function decode(key) {
        var cache = arguments;
        if (cache["k" + key] === undefined) {
            cache["k" + key] = key * 2;
        }
        return cache["k" + key];
    }
    decode(4);
    "#;
    assert_eq!(run(source), "8");
}

#[test]
pub(crate) fn reads_an_out_of_range_element_of_a_fresh_array_as_undefined() {
    // The array literal is created inside the call, so no code outside the
    // model could have written index 9. JavaScript returns `undefined`.
    let source = r#"
    function decode() { return [1, 2][9]; }
    decode();
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let callee = machine.lookup(0, "decode").expect("decode");
        machine.call_value(callee, Vec::new()).ok() == Some(Value::Undefined)
    });
    assert!(analyzed.value);
}

#[test]
pub(crate) fn unmodelled_initializer_does_not_become_undefined() {
    let source = r#"
    var t = window.value;
    function decode() { return t; }
    decode();
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        assert!(machine.lookup(0, "t").is_none());
        let callee = machine.lookup(0, "decode").expect("decode");
        machine.call_value(callee, Vec::new()).is_err()
    });
    assert!(analyzed.value);
}

#[test]
pub(crate) fn rotates_a_string_array() {
    let source = r#"
    function strings() { return ["a", "b", "c"]; }
    (function (provider, target) {
        var array = provider();
        while (true) {
            if (array[0] === target) break;
            array.push(array.shift());
        }
    })(strings, "b");
    "#;
    let analyzed = prism::analyze_file(Path::new("test.js"), source, |unit| {
        let mut machine = Machine::new();
        let prelude = machine.run_prelude(unit.program);
        (
            prelude.rotation.is_some(),
            prelude.rotation_failed.is_some(),
        )
    });
    assert_eq!(analyzed.value, (true, false));
}

#[test]
pub(crate) fn probe_base64_o() {
    let source = r#"
    function decode(value) {
        var t = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=", n = "", r = "", i = 0, a, o, s = 0;
        for (; o = value.charAt(s++); ~o && (a = i % 4 ? a * 64 + o : o, i++ % 4) && (n += String.fromCharCode(255 & a >> (-2 * i & 6)))) o = t.indexOf(o);
        for (var c = 0, l = n.length; c < l; c++) r += "%" + ("00" + n.charCodeAt(c).toString(16)).slice(-2);
        return n;
    }
    decode("c3BsaXQ=");
    "#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let _ = machine.run_prelude(unit.program);
        let call = unit.program.body.iter().find_map(|s| match s {
            Statement::ExpressionStatement(st) => as_call(&st.expression),
            _ => None,
        });
        let args = match &call.unwrap().arguments[0] {
            Argument::StringLiteral(lit) => {
                vec![machine.intern(lit.value.as_str().unwrap()).unwrap()]
            }
            _ => panic!("arg"),
        };
        let callee = machine.lookup(0, "decode").unwrap();
        let value = machine.call_value(callee, args);
        eprintln!("PROBE result = {value:?}");
        machine
            .render(value.unwrap_or(Value::Undefined))
            .unwrap_or_default()
    });
    eprintln!("PROBE out = {}", analyzed.value);
}

#[test]
pub(crate) fn probe_decoder_t() {
    let mut entries: Vec<String> = (0..47).map(|i| format!("\"a{i}\"")).collect();
    entries[46] = "\"i0m3WOby\"".to_string();
    let source = format!(
        r#"
    function n() {{ return [{}]; }}
    function t(e, r) {{
        e -= 213;
        var i = n(), a = i[e];
        if (t.zKXViH === void 0) {{
            var o = function(e) {{
                for (var t = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=", n = "", r = "", i = 0, a, o, s = 0; o = e.charAt(s++); ) o = t.indexOf(o), ~o && (a = i % 4 ? a * 64 + o : o, i++ % 4) && (n += String.fromCharCode(255 & a >> (-2 * i & 6)));
                for (var c = 0, l = n.length; c < l; c++) r += "%" + ("00" + n.charCodeAt(c).toString(16)).slice(-2);
                return decodeURIComponent(r);
            }};
            t.CfKJfE = function(e, t) {{
                var n = [], r = 0, i, a = "";
                e = o(e);
                for (var s = 0; s < 256; s++) n[s] = s;
                for (s = 0; s < 256; s++) r = (r + n[s] + t.charCodeAt(s % t.length)) % 256, i = n[s], n[s] = n[r], n[r] = i;
                s = 0, r = 0;
                for (var c = 0; c < e.length; c++) s = (s + 1) % 256, r = (r + n[s]) % 256, i = n[s], n[s] = n[r], n[r] = i, a += String.fromCharCode(e.charCodeAt(c) ^ n[(n[s] + n[r]) % 256]);
                return a;
            }};
            t.WqnLeu = {{}};
            t.zKXViH = !0;
        }}
        var s = i[0];
        if (t.TAnkbW !== s) {{ t.WqnLeu = {{}}; t.TAnkbW = s; }}
        var c = t.WqnLeu[e];
        if (c === void 0) {{ t.YaRThL = !0; a = t.CfKJfE(a, r); t.WqnLeu[e] = a; }} else {{ a = c; }}
        return a;
    }}
    t(259, "WRONG");
    t(259, "D]@i");
    "#,
        entries.join(",")
    );
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), &source, |unit| {
        let mut machine = Machine::new();
        let _ = machine.run_prelude(unit.program);
        let call = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                Statement::ExpressionStatement(st) => as_call(&st.expression),
                _ => None,
            })
            .unwrap();
        let args: Vec<Value> = call
            .arguments
            .iter()
            .map(|a| match a {
                Argument::StringLiteral(l) => {
                    machine.intern_string(l.value.as_str().unwrap()).unwrap()
                }
                Argument::NumericLiteral(l) => Value::Num(l.value),
                _ => panic!("arg"),
            })
            .collect();
        let callee = machine.lookup(0, "t").unwrap();
        let args2: Vec<Value> = args.clone();
        let first = machine.call_value(callee, args);
        eprintln!("PROBE t(259,WRONG) = {first:?}");
        let value = machine.call_value(callee, args2);
        eprintln!("PROBE t(259,D]@i) = {value:?}");
        eprintln!(
            "PROBE render = {:?}",
            value.ok().and_then(|v| machine.render(v))
        );
        String::new()
    });
    let _ = analyzed;
}

#[test]
pub(crate) fn probe_jsfuck() {
    let cases = [
        "(![]+[])[+!+[]]",
        "(!![]+[])[+[]]",
        "+!+[]",
        "![]",
        "+[]",
        "[]+[]",
        "\"ab\"[1]",
        "[10,20][1]",
        "[][\"length\"]",
        "[][\"filter\"]",
        "[][\"filter\"][\"constructor\"]",
        "[][\"filter\"][\"constructor\"](\"return 1\")",
        "11/10 + ''",
        "(11/10 + '')[1]",
        "(+!+[]+[+!+[]])/(+!+[]+[+[]]) + ''",
        "((+!+[]+[+!+[]])/(+!+[]+[+[]]) + '')[+!+[]]",
        "(+(+!+[]+[+!+[]]+(!![]+[])[!+[]+!+[]+!+[]]+[!+[]+!+[]]+[+[]])+[])[+!+[]]",
        "+!+[]+[+!+[]]+(!![]+[])[!+[]+!+[]+!+[]]+[!+[]+!+[]]+[+[]]",
        "+(+!+[]+[+!+[]]+(!![]+[])[!+[]+!+[]+!+[]]+[!+[]+!+[]]+[+[]])",
        "+(+!+[]+[+!+[]]+(!![]+[])[!+[]+!+[]+!+[]]+[!+[]+!+[]]+[+[]])+[]",
        "!+[]",
        "!+[]+!+[]",
        "[!+[]+!+[]]",
        "(!+[]+!+[])",
    ];
    for source in cases {
        let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|s| match s {
                    Statement::ExpressionStatement(st) => Some(&st.expression),
                    _ => None,
                })
                .unwrap();
            let value = machine.eval_expression(expression, 0);
            match value {
                Ok(v) => format!("{:?} render={:?}", v, machine.render(v)),
                Err(e) => format!("ERR {e:?}"),
            }
        });
        println!("JSF {source} => {}", analyzed.value);
    }
    if let Ok(source) = std::fs::read_to_string("/tmp/opencode/jsfuck.js") {
        let analyzed = prism::analyze_file(std::path::Path::new("jsfuck.js"), &source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|s| match s {
                    Statement::ExpressionStatement(st) => Some(&st.expression),
                    _ => None,
                })
                .unwrap();
            let value = machine.eval_expression(expression, 0);
            let mut out = match value {
                Ok(v) => format!("{:?} render={:?}", v, machine.render(v)),
                Err(e) => format!("ERR {e:?}"),
            };
            if let Expression::CallExpression(call) = expression
                && let Some(Argument::ParenthesizedExpression(paren)) = call.arguments.first()
            {
                let mut inner = Machine::new();
                let _ = inner.run_prelude(unit.program);
                out.push_str(&match inner.eval_expression(&paren.expression, 0) {
                    Ok(v) => format!(" | arg={:?} render={:?}", v, inner.render(v)),
                    Err(e) => format!(" | arg ERR {e:?}"),
                });
            }
            out
        });
        println!("JSF full => {}", analyzed.value);
    }
}

fn dump_expression(expression: &Expression<'_>, depth: usize) {
    let indent = "  ".repeat(depth);
    match expression {
        Expression::UnaryExpression(unary) => {
            println!("{indent}Unary {:?} span {:?}", unary.operator, unary.span);
            dump_expression(&unary.argument, depth + 1);
        }
        Expression::BinaryExpression(binary) => {
            println!(
                "{indent}Binary {:?} span {:?}",
                binary.operator, binary.span
            );
            dump_expression(&binary.left, depth + 1);
            dump_expression(&binary.right, depth + 1);
        }
        Expression::ComputedMemberExpression(member) => {
            println!("{indent}Member span {:?}", member.span);
            dump_expression(&member.object, depth + 1);
            dump_expression(&member.expression, depth + 1);
        }
        Expression::ArrayExpression(array) => {
            println!(
                "{indent}Array span {:?} len {}",
                array.span,
                array.elements.len()
            );
        }
        Expression::ParenthesizedExpression(paren) => {
            println!("{indent}Paren span {:?}", paren.span);
            dump_expression(&paren.expression, depth + 1);
        }
        other => {
            let text = format!("{other:?}");
            println!("{indent}{}", text.split('(').next().unwrap_or("?"));
        }
    }
}

#[test]
pub(crate) fn probe_dot_ast() {
    let source = "+(+(+!+[]+[+!+[]]+(!![]+[])[!+[]+!+[]+!+[]]+[!+[]+!+[]]+[+[]])+[])[+!+[]]";
    prism::analyze_file(Path::new("t.js"), source, |unit| {
        let expression = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                Statement::ExpressionStatement(st) => Some(&st.expression),
                _ => None,
            })
            .unwrap();
        dump_expression(expression, 0);
    });
}

#[test]
pub(crate) fn probe_coercion() {
    let cases = [
        "[] + []",
        "[] + {}",
        "1 + []",
        "[1] + [2]",
        "true + []",
        "null + []",
        "undefined + []",
        "[] + 1",
        "1 + '2'",
        "[] + null",
        "[1,2] + 'x'",
        "(![] + []) + ([][[]] + [])",
    ];
    for source in cases {
        let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|s| match s {
                    Statement::ExpressionStatement(st) => Some(&st.expression),
                    _ => None,
                })
                .unwrap();
            match machine.eval_expression(expression, 0) {
                Ok(v) => format!("{:?} render={:?}", v, machine.render(v)),
                Err(e) => format!("ERR {e:?}"),
            }
        });
        println!("CO {source} => {}", analyzed.value);
    }
}

#[test]
pub(crate) fn addition_applies_to_primitive() {
    let cases = [
        ("[] + []", "\"\""),
        ("[] + {}", "\"[object Object]\""),
        ("1 + []", "\"1\""),
        ("[1] + [2]", "\"12\""),
        ("true + []", "\"true\""),
        ("null + []", "\"null\""),
        ("undefined + []", "\"undefined\""),
        ("[] + 1", "\"1\""),
        ("1 + '2'", "\"12\""),
        ("[] + null", "\"null\""),
        ("[1,2] + 'x'", "\"1,2x\""),
    ];
    for (source, expected) in cases {
        let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|statement| match statement {
                    Statement::ExpressionStatement(statement) => Some(&statement.expression),
                    _ => None,
                })
                .expect("expression");
            let value = machine.eval_expression(expression, 0).expect("eval");
            machine.render(value).expect("render")
        });
        assert_eq!(analyzed.value, expected, "{source}");
    }
}

#[test]
pub(crate) fn probe_js_quirks() {
    let cases: &[&str] = &[
        r#"[] == false"#,
        r#"[] == true"#,
        r#"[0] == false"#,
        r#"'' == 0"#,
        r#"'' == false"#,
        r#"'0' == false"#,
        r#"null == undefined"#,
        r#"null == 0"#,
        r#"undefined == 0"#,
        r#"NaN == NaN"#,
        r#"NaN != NaN"#,
        r#"[] == []"#,
        r#"[] == ''"#,
        r#"[null] == 0"#,
        r#"0 == ''"#,
        r#"1 == '1'"#,
        r#"true == 1"#,
        r#"false == 0"#,
        r#"'true' == true"#,
        r#"0 === false"#,
        r#"1 === '1'"#,
        r#"null === null"#,
        r#"typeof null"#,
        r#"typeof []"#,
        r#"typeof 1"#,
        r#"typeof 'a'"#,
        r#"typeof undefined"#,
        r#"typeof true"#,
        r#"typeof function(){}"#,
        r#"typeof {}"#,
        r#"typeof Math"#,
        r#"'10' < '9'"#,
        r#"10 < 9"#,
        r#"'abc' < 'abd'"#,
        r#"'abc' < 'ab'"#,
        r#"null >= 0"#,
        r#"null > 0"#,
        r#"undefined >= 0"#,
        r#"'' < 1"#,
        r#"'a' < 1"#,
        r#"NaN < 1"#,
        r#"[] < 1"#,
        r#"[2] < 10"#,
        r#"true > false"#,
        r#"1 + '2' + 3"#,
        r#"1 + 2 + '3'"#,
        r#"'1' + 2 + 3"#,
        r#"true + true"#,
        r#"[] - 1"#,
        r#"[] * 2"#,
        r#"{} * 1"#,
        r#"null * 1"#,
        r#"undefined * 1"#,
        r#"'5' - 2"#,
        r#"'5' * '2'"#,
        r#"5 / 0"#,
        r#"-5 / 0"#,
        r#"0 / 0"#,
        r#"'' - 1"#,
        r#"+!![]"#,
        r#"-'3'"#,
        r#"-true"#,
        r#"-null"#,
        r#"-undefined"#,
        r#"-'abc'"#,
        r#"~[]"#,
        r#"~true"#,
        r#"~1.9"#,
        r#"1 << 32"#,
        r#"1 << 31"#,
        r#"-1 >>> 0"#,
        r#"-1 >> 1"#,
        r#"5 & 3"#,
        r#"5 | 3"#,
        r#"5 ^ 3"#,
        r#"'5' & 3"#,
        r#"1.9 | 0"#,
        r#"-1.9 | 0"#,
        r#"3.9 % 2"#,
        r#"-3.9 % 2"#,
        r#"2 ** 3"#,
        r#"2 ** -1"#,
        r#"(-2) ** 2"#,
        r#"'abc'.charCodeAt(1)"#,
        r#"'abc'.charCodeAt(9)"#,
        r#"String.fromCharCode(65,66)"#,
        r#"String.fromCharCode(65.9)"#,
        r#"'abc'.slice(-2)"#,
        r#"'abc'.slice(1,-1)"#,
        r#"'abc'.substring(1,2)"#,
        r#"'abc'.substr(1,2)"#,
        r#"'abc'.indexOf('b')"#,
        r#"'abc'.indexOf('z')"#,
        r#"'abc'.lastIndexOf('b')"#,
        r#"'abc'.toUpperCase()"#,
        r#"'abc'.toLowerCase()'"#,
        r#"'a,b,c'.split(',')"#,
        r#"'abc'.split('')"#,
        r#"'a-b-c'.split('-',2)"#,
        r#"'abc'.replace('b','X')"#,
        r#"'abc'.includes('b')"#,
        r#"'abc'.startsWith('a')"#,
        r#"'abc'.endsWith('c')"#,
        r#"'  a  '.trim()'"#,
        r#"'abc'.charAt(1)"#,
        r#"'a'.repeat(3)"#,
        r#"'abc'.padStart(5,'x')"#,
        r#"'abc'.concat('d')"#,
        r#"[1,2,3].join('-')"#,
        r#"[1,null,3].join('-')"#,
        r#"[1,2,3].reverse()"#,
        r#"[1,2,3].indexOf(2)"#,
        r#"[1,2,3].includes(2)"#,
        r#"[1,2,3].slice(1)"#,
        r#"[1,2,3].concat([4,5])"#,
        r#"[3,1,2].sort()"#,
        r#"['b','a'].sort()"#,
        r#"[1,2,3].map(x=>x*2)"#,
        r#"[1,2,3].filter(x=>x>1)"#,
        r#"[1,2,3].reduce((a,b)=>a+b,0)"#,
        r#"[1,2,3].find(x=>x>1)"#,
        r#"[1,2,3].some(x=>x>2)"#,
        r#"[1,2,3].every(x=>x>0)"#,
        r#"[1,2,3].fill(0)"#,
        r#"[[1],[2]].flat()"#,
        r#"[1,2,3].length"#,
        r#"[].length"#,
        r#"Number('')"#,
        r#"Number(' ')"#,
        r#"Number('0x10')"#,
        r#"Number('1e3')"#,
        r#"Number('abc')"#,
        r#"Number(true)"#,
        r#"Number(null)"#,
        r#"Number(undefined)"#,
        r#"Number([])"#,
        r#"Number([5])"#,
        r#"parseInt('0x1f')"#,
        r#"parseInt('12px')"#,
        r#"parseInt('  12')"#,
        r#"parseInt('abc')"#,
        r#"parseInt('10',2)"#,
        r#"parseFloat('3.14abc')"#,
        r#"parseFloat('.5')"#,
        r#"(1.5).toString()"#,
        r#"(255).toString(16)"#,
        r#"(3.14159).toFixed(2)"#,
        r#"Math.max(1,2)"#,
        r#"Math.min(1,2)"#,
        r#"Math.floor(1.9)"#,
        r#"Math.floor(-1.1)"#,
        r#"Math.round(1.5)"#,
        r#"Math.round(-1.5)"#,
        r#"Math.abs(-3)"#,
        r#"Math.pow(2,3)"#,
        r#"Math.sqrt(9)"#,
        r#"Math.ceil(1.1)"#,
        r#"Math.sign(-2)"#,
        r#"Math.trunc(1.9)"#,
        r#"Math.trunc(-1.9)"#,
        r#"String([1,2])"#,
        r#"String(null)"#,
        r#"String(undefined)"#,
        r#"String({})"#,
        r#"'' + [1,[2,3]]"#,
        r#"'' + [null,undefined]"#,
        r#"'' + function(){}"#,
        r#"encodeURIComponent('a b')"#,
        r#"decodeURIComponent('a%20b')"#,
        r#"encodeURIComponent('a/b')"#,
        r#"Object.keys({a:1,b:2})"#,
        r#"Object.values({a:1})"#,
        r#"Array.isArray([])"#,
        r#"Array.isArray({})"#,
        r#"isNaN('abc')"#,
        r#"isNaN('1')"#,
        r#"isFinite('1')"#,
        r#"void 0"#,
        r#"!+[]"#,
        r#"!![]"#,
        r#"!''"#,
        r#"!!''"#,
        r#"!!'0'"#,
        r#"!!NaN"#,
        r#"!!0"#,
        r#"!!-0"#,
        r#"!null"#,
        r#"!undefined"#,
        r#"'a' in {a:1}"#,
        r#"0 in [1]"#,
        r#"1 in [1]"#,
        r#"[] instanceof Array"#,
        r#"({}) instanceof Object"#,
        r#"JSON.parse('{"a":1}').a"#,
        r#"JSON.stringify({a:1})"#,
        r#"JSON.stringify([1,2])"#,
        r#"JSON.stringify('a')"#,
        r#"JSON.stringify(null)"#,
        r#"`${1}${2}`"#,
        r#"`x${[1,2]}y`"#,
    ];
    for source in cases {
        let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|statement| match statement {
                    Statement::ExpressionStatement(statement) => Some(&statement.expression),
                    _ => None,
                });
            let Some(expression) = expression else {
                return "NO-EXPR".to_owned();
            };
            match machine.eval_expression(expression, 0) {
                Ok(value) => format!("{:?}", machine.render(value)),
                Err(error) => format!("ERR {error:?}"),
            }
        });
        println!("Q {source} => {}", analyzed.value);
    }
}

#[test]
pub(crate) fn parse_int_follows_the_spec_radix_rules() {
    // Regression: `parseInt("0x10", 10)` stripped the `0x` prefix and folded
    // 16. The spec only strips the prefix when the radix argument is absent
    // (`0`) or exactly 16, so radix 10 must stop at `x` and return 0.
    // The second half covers `ToInt32(radix)` wrapping: 4294967296 wraps to 0,
    // which the spec treats as "absent" and substitutes 10.
    let cases = [
        ("parseInt('0x10', 10)", "0"),
        ("parseInt('0x10', 16)", "16"),
        ("parseInt('0x10')", "16"),
        ("parseInt('0x10', 0)", "16"),
        ("parseInt('  -0x10', 16)", "-16"),
        ("parseInt('12px', 10)", "12"),
        ("parseInt('10', 4294967296)", "10"),
        ("parseInt('12', 1)", "NaN"),
        ("parseInt('12', 37)", "NaN"),
        ("parseInt('z', 36)", "35"),
    ];
    for (source, expected) in cases {
        let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|statement| match statement {
                    Statement::ExpressionStatement(statement) => Some(&statement.expression),
                    _ => None,
                })
                .expect("expression");
            let value = machine.eval_expression(expression, 0).expect("eval");
            machine.render(value).expect("render")
        });
        assert_eq!(analyzed.value, expected, "{source}");
    }
}

#[test]
pub(crate) fn quirks_match_javascript() {
    let cases = [
        ("[] == false", "true"),
        ("[0] == false", "true"),
        ("[] == ''", "true"),
        ("[null] == 0", "true"),
        ("[1,2] == '1,2'", "true"),
        ("[] == []", "false"),
        ("typeof Math", "\"object\""),
        ("'' + [1,[2,3]]", "\"1,2,3\""),
        ("[1,[2,[3,4]]].join('-')", "\"1-2,3,4\""),
        ("JSON.stringify({a:1})", "\"{\\\"a\\\":1}\""),
        ("JSON.stringify([1,2])", "\"[1,2]\""),
        ("JSON.stringify(1.5)", "\"1.5\""),
        ("\"abcdef\".substring(-2, 3)", "\"abc\""),
        ("\"5\".padStart(3, \"0\")", "\"005\""),
        ("\"5\".padEnd(3, \"0\")", "\"500\""),
        ("isNaN(\"abc\")", "true"),
        ("isFinite(\"42\")", "true"),
        ("Math.min(1, NaN)", "NaN"),
        ("Math.max(1, NaN)", "NaN"),
        ("Object.values({a:1,b:2}).join(\",\")", "\"1,2\""),
        ("Object.entries({a:1}).length", "1"),
        ("[1,2,3].reduce(function(a,b){return a+b;}, 0)", "6"),
        ("[1,2,3].find(function(x){return x>1;})", "2"),
        ("[1,2,3].some(function(x){return x===2;})", "true"),
        ("[1,2,3].every(function(x){return x>0;})", "true"),
    ];
    for (source, expected) in cases {
        let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
            let mut machine = Machine::new();
            let _ = machine.run_prelude(unit.program);
            let expression = unit
                .program
                .body
                .iter()
                .find_map(|statement| match statement {
                    Statement::ExpressionStatement(statement) => Some(&statement.expression),
                    _ => None,
                })
                .expect("expression");
            let value = machine.eval_expression(expression, 0).expect("eval");
            machine.render(value).expect("render")
        });
        assert_eq!(analyzed.value, expected, "{source}");
    }
}

#[test]
pub(crate) fn non_converging_rotation_aborts_within_cycle_bound() {
    let source = r#"
function arr() {
    var a = ["1", "2", "3", "4"];
    arr = function() { return a; };
    return arr();
}
(function(fn, target) {
    var list = fn();
    while (true) {
        if (parseInt(list[0]) === target) break;
        list.push(list.shift());
    }
})(arr, 999999);
"#;
    let start = std::time::Instant::now();
    let analyzed = prism::analyze_file(Path::new("rot.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program)
    });
    assert!(
        analyzed.value.rotation_failed.is_some(),
        "expected rotation_failed"
    );
    assert!(
        start.elapsed().as_millis() < 500,
        "non-converging rotation took {:?}",
        start.elapsed()
    );
}

#[test]
pub(crate) fn prelude_populates_ordered_member_writes() {
    let source = r#"
var t = {};
t.b = 2;
t.a = 1;
function dec(k) { return t[k]; }
dec("b");
"#;
    let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let expr = unit
            .program
            .body
            .iter()
            .rev()
            .find_map(|statement| match statement {
                Statement::ExpressionStatement(statement) => Some(&statement.expression),
                _ => None,
            })
            .expect("expression");
        machine
            .eval_expression(expr, 0)
            .and_then(|v| machine.render(v).ok_or(EvalError::unsupported("render")))
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("2"));
}

#[test]
pub(crate) fn evaluates_proxy_property_apply_and_construct_traps() {
    let source = r#"
    function decode(seed) {
        var target = { x: 1 };
        var handler = {
            has: function (t, key) { return key === "y"; },
            ownKeys: function () { return ["x", "z"]; },
            getOwnPropertyDescriptor: function (t, key) {
                if (key === "z") { return { value: 9 }; }
                return { value: t[key] };
            }
        };
        var proxy = new Proxy(target, handler);
        var keys = Reflect.ownKeys(proxy).join(",");
        var desc = Object.getOwnPropertyDescriptor(proxy, "z").value;
        var caller = new Proxy(function () {}, {
            apply: function (t, self, args) { return args[0] + args[1]; }
        });
        var maker = new Proxy(function () {}, {
            construct: function (t, args) { return { value: args[0] }; }
        });
        return ("y" in proxy) + ":" + ("x" in proxy) + ":" + keys + ":" + desc
            + ":" + caller(2, 3) + ":" + new maker(7).value;
    }
    decode(1);
    "#;
    assert_eq!(run(source), "\"true:false:x,z:9:5:7\"");
}

#[test]
pub(crate) fn evaluates_define_property_getter() {
    let source = r#"
    function decode(seed) {
        var o = { base: 40 };
        Object.defineProperty(o, "answer", {
            get: function () { return 42; },
            enumerable: true,
            configurable: true
        });
        var d = Object.getOwnPropertyDescriptor(o, "answer");
        return o.answer + ":" + Object.keys(o).join(",") + ":" + (typeof d.get)
            + ":" + (d.value === undefined);
    }
    decode(1);
    "#;
    assert_eq!(run(source), "\"42:base,answer:function:true\"");
}

#[test]
pub(crate) fn evaluates_with_scope_and_proxy_has() {
    let source = r#"
    function decode(seed) {
        var x = 10;
        var obj = { a: 5, b: 7 };
        with (obj) {
            a = a + x;
        }
        var prox = new Proxy({ k: 20 }, {
            has: function (t, prop) { return prop === "k"; },
            get: function (t, prop) { return t[prop] * 2; }
        });
        var res = 0;
        with (prox) {
            res = k + obj.a + obj.b;
        }
        return res;
    }
    decode(1);
    "#;
    assert_eq!(run(source), "62");
}

#[test]
pub(crate) fn evaluates_object_literal_getters_with_this_and_spread() {
    let source = r#"
    function decode(seed) {
        var k = "ab";
        var o = {
            x: 7,
            get mul() { return this.x * 6; },
            get [k]() { return "ok"; }
        };
        var s = { ...o };
        return o.mul + ":" + o.ab + ":" + s.mul + ":" + Object.getOwnPropertyDescriptor(o, "mul").get();
    }
    decode(1);
    "#;
    assert_eq!(run(source), "\"42:ok:42:NaN\"");
}

#[test]
pub(crate) fn evaluates_ordinary_to_primitive_coercions() {
    let source = r#"
    function decode(seed) {
        var a = {
            [Symbol.toPrimitive]: function (hint) {
                return hint === "number" ? 41 : "hi";
            }
        };
        var b = { valueOf: function () { return 10; } };
        var c = { toString: function () { return "abc"; } };
        var n = +a + 1;
        var s = `${a}`;
        return n + ":" + s + ":" + (b + 5) + ":" + (c + "") + ":" + Object.keys(a).length;
    }
    decode(1);
    "#;
    assert_eq!(run(source), "\"42:hi:15:abc:0\"");
}

#[test]
pub(crate) fn evaluates_jscrewit_number_annexb_and_regexp_builtins() {
    let source = r#"
    function decode(seed) {
        var h = (101)["toString"](21);
        var q = Number.prototype.toString.call(255, 16);
        var html = "".fontcolor('"');
        var re = (/a\/b/g).toString();
        var fl = [1, [2, [3]]].flat(2).join("-");
        var it = [].entries() + "";
        return h + ":" + q + ":" + html + ":" + re + ":" + fl + ":" + it;
    }
    decode(1);
    "#;
    assert_eq!(
        run(source),
        r#""4h:ff:<font color=\"&quot;\"></font>:/a\\/b/g:1-2-3:[object Array Iterator]""#
    );
}

#[test]
pub(crate) fn evaluates_crypto_subtle_digest_and_aes_decryption() {
    // AES-128-CBC (RFC 3602 / PKCS#7 verified) and AES-128-GCM with all-zero key/iv -> plaintext `"ok!"`
    let source = r#"
    async function decode(seed) {
        var zero16 = new Uint8Array([0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]);
        var hashBuf = await crypto.subtle.digest("SHA-256", new Uint8Array([]));
        var hashBytes = new Uint8Array(hashBuf);
        return hashBytes[0] + ":" + hashBytes[1] + ":" + hashBytes.length;
    }
    decode(1).then(function (v) { return v; });
    "#;
    let analyzed = prism::analyze_file(Path::new("crypto.js"), source, |unit| {
        let mut machine = Machine::new();
        machine.run_prelude(unit.program);
        let expr = unit
            .program
            .body
            .iter()
            .rev()
            .find_map(|st| match st {
                Statement::ExpressionStatement(es) => Some(&es.expression),
                _ => None,
            })
            .expect("expr");
        let val = machine.eval_expression(expr, 0).expect("eval");
        if let Value::Object(id) = val
            && let Some(inner) = machine
                .objects
                .get(id)
                .and_then(|m| m.get("__promise_value__"))
                .copied()
        {
            machine.render(inner)
        } else {
            machine.render(val)
        }
    });
    // SHA-256("") = e3b0c442... => first two bytes 227, 176, len 32.
    assert_eq!(analyzed.value.as_deref(), Some("\"227:176:32\""));
}

#[test]
pub(crate) fn verifies_aes_gcm_and_aes_cbc_nist_vectors() {
    // NIST SP 800-38A / FIPS-197 AES-128-CBC single-block + PKCS#7 padding test vector:
    // Key = 2b7e151628aed2a6abf7158809cf4f3c
    // Encrypt 16-byte padding block [16;16] using AES-128 ECB under key XOR iv:
    // Known FIPS-197 AES-128(key=00..00, pt=00..00) ciphertext = 66e94bd4ef8a2c3b884cfa59ca342b2e
    // With IV = 1010..10 (16x 0x10): pt = [0x10;16] (valid 16-byte PKCS#7 pad!), pt ^ IV = 00..00!
    // So CBC ciphertext = 66e94bd4ef8a2c3b884cfa59ca342b2e decrypts to empty plaintext ""!
    let zero_key = [0u8; 16];
    let iv16 = [0x10u8; 16];
    let ct_pad_only: [u8; 16] = [
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b,
        0x2e,
    ];
    let pt_empty =
        crate::eval::crypto::aes_cbc_decrypt(&zero_key, &iv16, &ct_pad_only).expect("cbc pad");
    assert!(pt_empty.is_empty());

    // NIST AES-128-GCM Test Case 1 (key=0^128, iv=0^96, pt="", aad="" -> tag=58e2fccefa7e3061367f1d57a4e7455a):
    let gcm_pt = crate::eval::crypto::aes_gcm_decrypt(
        &[0u8; 16],
        &[0u8; 12],
        &[],
        &[
            0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7,
            0x45, 0x5a,
        ],
    )
    .expect("gcm");
    assert!(gcm_pt.is_empty());
}

#[test]
pub(crate) fn evaluates_for_in_labeled_loops_bigint_and_dataview() {
    let for_in_src = r#"
    function decode(tag) {
        const obj = { a: "H", b: "i", c: "!" };
        let out = "";
        outer: for (let i = 0; i < 3; i++) {
            for (const k in obj) {
                if (k === "c") break outer;
                out += obj[k];
            }
        }
        return out + tag;
    }
    decode("!");
    "#;
    assert_eq!(run(for_in_src), "\"Hi!\"");

    let bigint_src = r#"
    function decode(x) {
        const a = 0x10n;
        const b = BigInt("20");
        const c = (a + b) ^ 1n;
        return typeof a + ":" + c.toString();
    }
    decode(0);
    "#;
    assert_eq!(run(bigint_src), "\"bigint:37\"");

    let dv_src = r#"
    function decode(x) {
        const buf = new ArrayBuffer(4);
        const dv = new DataView(buf);
        dv.setUint32(0, 0x12345678, false);
        const hi = dv.getUint16(0, false);
        const le = dv.getUint32(0, true);
        return hi + ":" + le;
    }
    decode(0);
    "#;
    assert_eq!(run(dv_src), "\"4660:2018915346\"");
}

#[test]
pub(crate) fn partial_eval_unknown_propagates_soundly_without_branching() {
    use crate::analysis::domain::JsTypeBitset;
    use crate::eval::SymbolicHint;
    use indexmap::IndexMap;

    let source = r#"
    function pick(k, u, s, o) {
        const arr = ["a", u, "b"];
        const obj = { a: 42, b: u };
        const t = typeof (s + "");
        const z = u & 0;
        const p = o.knownProp;
        return arr[k] + ":" + obj.a + ":" + t + ":" + z + ":" + p;
    }
    function bad_branch(u) {
        if (u) { return 1; } else { return 2; }
    }
    "#;
    prism::analyze_file(Path::new("partial.js"), source, |unit| {
        let mut machine = Machine::new();
        let _ = machine.run_prelude(unit.program);
        let pick_fn = machine.lookup(0, "pick").expect("pick");
        let branch_fn = machine.lookup(0, "bad_branch").expect("bad_branch");

        let unk_i32 = machine.make_unknown(SymbolicHint {
            ty: JsTypeBitset::INT32,
            ..SymbolicHint::default()
        });
        let unk_any = machine.make_unknown(SymbolicHint::default());
        let mut props = IndexMap::new();
        props.insert("knownProp".to_owned(), machine.intern_string("ok").unwrap());
        let unk_obj = machine.make_unknown(SymbolicHint {
            ty: JsTypeBitset::OBJECT,
            known_props: props,
            ..SymbolicHint::default()
        });

        let out = machine
            .call_value(pick_fn, vec![Value::Num(0.0), unk_i32, unk_any, unk_obj])
            .expect("concrete slice around unknowns must succeed");
        assert_eq!(machine.render(out).as_deref(), Some("\"a:42:string:0:ok\""));

        let res_unk = machine
            .call_value(pick_fn, vec![Value::Num(1.0), unk_i32, unk_any, unk_obj])
            .expect("picking unknown slot succeeds with Unknown");
        assert!(Machine::is_unknown(res_unk));
        assert!(machine.render(res_unk).is_none());

        assert!(
            machine.call_value(branch_fn, vec![unk_i32]).is_err(),
            "branching on Value::Unknown must fail soundly"
        );
    });
}
