use crate::eval::builtins::MAX_DYNAMIC_TOTAL;
use crate::eval::{EvalError, Machine, parse_number};

/// The budget counts *bytes attempted*, not successful parses.
///
/// Regression: `dynamic_function` and `dynamic_eval` returned on a parse
/// failure before the budget advanced, so a stream of malformed
/// `Function`/`eval` bodies grew the arena without ever reaching the cap.
#[test]
fn malformed_dynamic_sources_consume_the_budget() {
    let mut machine = Machine::new();
    let chunk = " ".repeat(64 * 1024);
    let attempts = MAX_DYNAMIC_TOTAL / chunk.len();
    for attempt in 0..attempts {
        match machine.dynamic_function(&chunk) {
            Err(EvalError::Unsupported(_)) => {}
            other => panic!("attempt {attempt} should fail to parse, got {other:?}"),
        }
    }
    match machine.dynamic_function("return 1") {
        Err(EvalError::Budget) => {}
        other => panic!("cap should be reached after {attempts} failures, got {other:?}"),
    }
}

#[test]
fn ecma262_parse_number_rejects_rust_inf_and_signed_radix_prefixes() {
    assert!(parse_number("inf").is_nan());
    assert!(parse_number("-inf").is_nan());
    assert!(parse_number("infinity").is_nan());
    assert!(parse_number("0x+10").is_nan());
    assert!(parse_number("0b+1").is_nan());
    assert_eq!(parse_number("Infinity"), f64::INFINITY);
    assert_eq!(parse_number("-Infinity"), f64::NEG_INFINITY);
    assert_eq!(parse_number("0x10"), 16.0);
    assert_eq!(parse_number("0b101"), 5.0);
    assert_eq!(parse_number("0o17"), 15.0);
}

#[test]
fn buffer_from_hex_and_tostring() {
    let source = r#"Buffer.from("6869","hex").toString("utf8")"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"hi\""));
}

#[test]
fn for_of_over_string_in_eval() {
    let source = r#"(function(){ var out=""; for (var c of "ab") { out += c; } return out; })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"ab\""));
}

#[test]
fn number_to_string_radix() {
    let source = r#"(255).toString(16)"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"ff\""));
}

#[test]
fn object_define_property_value() {
    let source =
        r#"(function(){ var o={}; Object.defineProperty(o,"a",{value:1}); return o.a; })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("1"));
}

#[test]
fn reflect_get_set_has_ownkeys() {
    let source = r#"(function(){
      var o = {a:1};
      var g = Reflect.get(o, "a");
      Reflect.set(o, "b", 2);
      var h = Reflect.has(o, "b");
      var k = Reflect.ownKeys(o).join(",");
      return g + ":" + o.b + ":" + h + ":" + k;
    })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"1:2:true:a,b\""));
}

#[test]
fn reflect_apply_and_object_assign() {
    let source = r#"(function(){ var o = Object.assign({a:1},{b:2}); return o.a + ":" + o.b; })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"1:2\""));
}

#[test]
fn object_assign_copies_sources() {
    let source =
        r#"(function(){ var o = Object.assign({a:1},{b:2},{a:3}); return o.a + ":" + o.b; })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"3:2\""));
}

#[test]
fn reflect_apply_calls_builtin() {
    let source = r#"Reflect.apply(String, null, [123])"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine
            .eval_expression(expr, 0)
            .map_err(|e| eprintln!("e={e:?}"))
            .ok()
            .and_then(|v| machine.render(v))
    });
    eprintln!("v={:?}", analyzed.value);
    assert_eq!(analyzed.value.as_deref(), Some("\"123\""));
}

#[test]
fn reflect_define_property_and_get_descriptor() {
    let source = r#"(function(){
      var o = {};
      var ok = Reflect.defineProperty(o, "x", {value: 42});
      var d = Reflect.getOwnPropertyDescriptor(o, "x");
      return ok + ":" + o.x + ":" + d.value + ":" + d.writable;
    })()"#;
    let analyzed = prism::analyze_file(std::path::Path::new("t.js"), source, |unit| {
        let mut machine = Machine::new();
        let expr = unit
            .program
            .body
            .iter()
            .find_map(|s| match s {
                oxc_ast::ast::Statement::ExpressionStatement(e) => Some(&e.expression),
                _ => None,
            })
            .unwrap();
        machine.eval_expression(expr, 0).and_then(|v| {
            machine
                .render(v)
                .ok_or(crate::eval::EvalError::unsupported("render"))
        })
    });
    assert_eq!(analyzed.value.ok().as_deref(), Some("\"true:42:42:true\""));
}
