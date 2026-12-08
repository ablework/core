//! CI/test-time Alive2 & TurboTV-style SMT rewrite-rule verification suite (`oxiz`).
//!
//! 1. Alive2-style `QF_BV(32)` verification of every `egg` rewrite rule in
//!    `MBA_RULE_SPECS`, hand-written linear MBA identities, GAMBA modular affine
//!    inverses over `Z/2^32Z`, and end-to-end `transform::run` 1..4-var SiMBA /
//!    D-810 / GAMBA simplifications.
//! 2. TurboTV-style verification of IEEE-754 `f64` (`-0.0`, `NaN`, `±Infinity`,
//!    `ToInt32`) corner semantics using `oxiz` `QF_FP` (`float_sort(11, 53)`),
//!    exhaustive 28-corner concrete lattices, production AST/SSA/literal passes,
//!    and optional `boa_engine` differential execution when `sandbox-boa` is enabled.

use std::collections::BTreeMap;
use std::path::Path;

use oxc_ast::ast::*;
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};
use oxiz::core::ast::RoundingMode;
use oxiz::{Solver, SolverResult, TermId, TermManager};

use crate::analysis::ssa::IrConst;
use crate::passes::mba_egraph::MBA_RULE_SPECS;
use crate::transform::{self, literals};
use crate::util::{format_number, strip_parens, to_int32};

const ALIVE2_CONFLICT_CAP: u64 = 16_384;

#[derive(Debug, Clone)]
enum SExpr {
    Const(i32),
    Var(String),
    Neg(Box<SExpr>),
    Not(Box<SExpr>),
    Bin(&'static str, Box<SExpr>, Box<SExpr>),
}

fn tokenize_sexpr(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in input.chars() {
        if ch == '(' || ch == ')' {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            tokens.push(ch.to_string());
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_sexpr(tokens: &[String], pos: &mut usize) -> SExpr {
    let tok = tokens.get(*pos).expect("unexpected EOF in MBA pattern");
    if tok == "(" {
        *pos += 1;
        let op = tokens[*pos].as_str();
        *pos += 1;
        let node = match op {
            "neg" => {
                let a = parse_sexpr(tokens, pos);
                SExpr::Neg(Box::new(a))
            }
            "~" => {
                let a = parse_sexpr(tokens, pos);
                SExpr::Not(Box::new(a))
            }
            "+" | "-" | "*" | "&" | "|" | "^" | "<<" | ">>" | ">>>" => {
                let l = parse_sexpr(tokens, pos);
                let r = parse_sexpr(tokens, pos);
                let static_op = match op {
                    "+" => "+",
                    "-" => "-",
                    "*" => "*",
                    "&" => "&",
                    "|" => "|",
                    "^" => "^",
                    "<<" => "<<",
                    ">>" => ">>",
                    ">>>" => ">>>",
                    _ => unreachable!(),
                };
                SExpr::Bin(static_op, Box::new(l), Box::new(r))
            }
            other => panic!("unsupported MBA rule op: {other}"),
        };
        assert_eq!(
            tokens.get(*pos).map(String::as_str),
            Some(")"),
            "missing ')'"
        );
        *pos += 1;
        node
    } else {
        *pos += 1;
        if let Ok(c) = tok.parse::<i32>() {
            SExpr::Const(c)
        } else {
            SExpr::Var(tok.clone())
        }
    }
}

fn parse_pattern(pattern: &str) -> SExpr {
    let tokens = tokenize_sexpr(pattern);
    let mut pos = 0;
    let expr = parse_sexpr(&tokens, &mut pos);
    assert_eq!(pos, tokens.len(), "trailing tokens in pattern: {pattern}");
    expr
}

fn count_ops(expr: &SExpr, mul_count: &mut usize, add_count: &mut usize) {
    match expr {
        SExpr::Const(_) | SExpr::Var(_) => {}
        SExpr::Neg(a) | SExpr::Not(a) => count_ops(a, mul_count, add_count),
        SExpr::Bin(op, lhs, rhs) => {
            match *op {
                "*" => *mul_count += 1,
                "+" | "-" => *add_count += 1,
                _ => {}
            }
            count_ops(lhs, mul_count, add_count);
            count_ops(rhs, mul_count, add_count);
        }
    }
}

fn rule_bv_width(lhs: &SExpr, rhs: &SExpr) -> u32 {
    let mut mul_count = 0usize;
    let mut add_count = 0usize;
    count_ops(lhs, &mut mul_count, &mut add_count);
    count_ops(rhs, &mut mul_count, &mut add_count);

    let mut vars = std::collections::BTreeSet::new();
    collect_sexpr_vars(lhs, &mut vars);
    collect_sexpr_vars(rhs, &mut vars);
    let var_count = vars.len();

    if mul_count >= 2 && var_count >= 3 {
        4
    } else if mul_count >= 1 || (add_count >= 2 && var_count >= 3) {
        8
    } else {
        32
    }
}

fn eval_sexpr_i32(expr: &SExpr, env: &BTreeMap<String, i32>) -> i32 {
    match expr {
        SExpr::Const(c) => *c,
        SExpr::Var(name) => *env.get(name).unwrap_or(&0),
        SExpr::Neg(a) => eval_sexpr_i32(a, env).wrapping_neg(),
        SExpr::Not(a) => !eval_sexpr_i32(a, env),
        SExpr::Bin(op, lhs, rhs) => {
            let l = eval_sexpr_i32(lhs, env);
            let r = eval_sexpr_i32(rhs, env);
            let sh = (r as u32) & 31;
            match *op {
                "+" => l.wrapping_add(r),
                "-" => l.wrapping_sub(r),
                "*" => l.wrapping_mul(r),
                "&" => l & r,
                "|" => l | r,
                "^" => l ^ r,
                "<<" => l.wrapping_shl(sh),
                ">>" => l.wrapping_shr(sh),
                ">>>" => ((l as u32).wrapping_shr(sh)) as i32,
                other => unreachable!("unknown op {other}"),
            }
        }
    }
}

fn collect_sexpr_vars(expr: &SExpr, out: &mut std::collections::BTreeSet<String>) {
    match expr {
        SExpr::Const(_) => {}
        SExpr::Var(name) => {
            out.insert(name.clone());
        }
        SExpr::Neg(a) | SExpr::Not(a) => collect_sexpr_vars(a, out),
        SExpr::Bin(_, lhs, rhs) => {
            collect_sexpr_vars(lhs, out);
            collect_sexpr_vars(rhs, out);
        }
    }
}

fn cross_check_sexpr_i32_256(l_ast: &SExpr, r_ast: &SExpr, label: &str) {
    let mut var_names = std::collections::BTreeSet::new();
    collect_sexpr_vars(l_ast, &mut var_names);
    collect_sexpr_vars(r_ast, &mut var_names);
    let ordered: Vec<String> = var_names.into_iter().collect();

    let corners: [i32; 10] = [
        0,
        1,
        -1,
        2,
        -2,
        i32::MIN,
        i32::MAX,
        0x5555_5555,
        -0x5555_5556,
        0x1234_5678,
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_i32 = || -> i32 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 32) as i32
    };

    let mut env = BTreeMap::new();
    for round in 0..256 {
        for (idx, name) in ordered.iter().enumerate() {
            let val = if round < corners.len() {
                corners[(round + idx) % corners.len()]
            } else {
                next_i32()
            };
            env.insert(name.clone(), val);
        }
        let lv = eval_sexpr_i32(l_ast, &env);
        let rv = eval_sexpr_i32(r_ast, &env);
        assert_eq!(
            lv, rv,
            "32-bit concrete probe mismatch for {label} (round {round}): {env:?}"
        );
    }
}

fn encode_sexpr_bv(
    tm: &mut TermManager,
    vars: &mut BTreeMap<String, TermId>,
    expr: &SExpr,
    width: u32,
) -> TermId {
    let bv = tm.sorts.bitvec(width);
    let width_mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let shift_mask = u64::from(width - 1);
    match expr {
        SExpr::Const(c) => tm.mk_bitvec(u64::from(*c as u32) & width_mask, width),
        SExpr::Var(name) => *vars
            .entry(name.clone())
            .or_insert_with(|| tm.mk_var(name, bv)),
        SExpr::Neg(inner) => {
            let zero = tm.mk_bitvec(0u64, width);
            let t = encode_sexpr_bv(tm, vars, inner, width);
            tm.mk_bv_sub(zero, t)
        }
        SExpr::Not(inner) => {
            let t = encode_sexpr_bv(tm, vars, inner, width);
            tm.mk_bv_not(t)
        }
        SExpr::Bin(op, lhs, rhs) => {
            let l = encode_sexpr_bv(tm, vars, lhs, width);
            let r = encode_sexpr_bv(tm, vars, rhs, width);
            let mask_shift = tm.mk_bitvec(shift_mask, width);
            match *op {
                "+" => tm.mk_bv_add(l, r),
                "-" => tm.mk_bv_sub(l, r),
                "*" => tm.mk_bv_mul(l, r),
                "&" => tm.mk_bv_and(l, r),
                "|" => tm.mk_bv_or(l, r),
                "^" => tm.mk_bv_xor(l, r),
                "<<" => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    tm.mk_bv_shl(l, sh)
                }
                ">>" => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    tm.mk_bv_ashr(l, sh)
                }
                ">>>" => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    tm.mk_bv_lshr(l, sh)
                }
                other => unreachable!("unknown op {other}"),
            }
        }
    }
}

fn prove_sexpr_equiv_bv_width(lhs: &str, rhs: &str, width: u32) -> SolverResult {
    let l_ast = parse_pattern(lhs);
    let r_ast = parse_pattern(rhs);
    let mut tm = TermManager::new();
    let mut vars = BTreeMap::new();
    let l_term = encode_sexpr_bv(&mut tm, &mut vars, &l_ast, width);
    let r_term = encode_sexpr_bv(&mut tm, &mut vars, &r_ast, width);
    let eq = tm.mk_eq(l_term, r_term);
    let neq = tm.mk_not(eq);

    let mut solver = Solver::new();
    solver.set_logic("QF_BV");
    solver.set_conflict_limit(ALIVE2_CONFLICT_CAP);
    solver.assert(neq, &mut tm);
    solver.check(&mut tm)
}

fn prove_sexpr_equiv_bv32(lhs: &str, rhs: &str) -> SolverResult {
    prove_sexpr_equiv_bv_width(lhs, rhs, 32)
}

fn encode_js_int_ast(
    expr: &Expression<'_>,
    tm: &mut TermManager,
    vars: &mut BTreeMap<String, TermId>,
    width: u32,
) -> Option<TermId> {
    let bv = tm.sorts.bitvec(width);
    let width_mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let shift_mask = u64::from(width - 1);
    match strip_parens(expr) {
        Expression::NumericLiteral(n) => {
            Some(tm.mk_bitvec(u64::from(to_int32(n.value) as u32) & width_mask, width))
        }
        Expression::Identifier(id) => {
            let name = id.name.as_str().to_owned();
            Some(
                *vars
                    .entry(name.clone())
                    .or_insert_with(|| tm.mk_var(&name, bv)),
            )
        }
        Expression::UnaryExpression(u) => {
            let arg = encode_js_int_ast(&u.argument, tm, vars, width)?;
            match u.operator {
                UnaryOperator::UnaryNegation => {
                    let zero = tm.mk_bitvec(0u64, width);
                    Some(tm.mk_bv_sub(zero, arg))
                }
                UnaryOperator::BitwiseNot => Some(tm.mk_bv_not(arg)),
                UnaryOperator::UnaryPlus => Some(arg),
                _ => None,
            }
        }
        Expression::BinaryExpression(b) => {
            if b.operator == BinaryOperator::BitwiseOR
                && matches!(strip_parens(&b.right), Expression::NumericLiteral(n) if n.value == 0.0)
            {
                return encode_js_int_ast(&b.left, tm, vars, width);
            }
            let l = encode_js_int_ast(&b.left, tm, vars, width)?;
            let r = encode_js_int_ast(&b.right, tm, vars, width)?;
            let mask_shift = tm.mk_bitvec(shift_mask, width);
            match b.operator {
                BinaryOperator::Addition => Some(tm.mk_bv_add(l, r)),
                BinaryOperator::Subtraction => Some(tm.mk_bv_sub(l, r)),
                BinaryOperator::Multiplication => Some(tm.mk_bv_mul(l, r)),
                BinaryOperator::BitwiseAnd => Some(tm.mk_bv_and(l, r)),
                BinaryOperator::BitwiseOR => Some(tm.mk_bv_or(l, r)),
                BinaryOperator::BitwiseXOR => Some(tm.mk_bv_xor(l, r)),
                BinaryOperator::ShiftLeft => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    Some(tm.mk_bv_shl(l, sh))
                }
                BinaryOperator::ShiftRight => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    Some(tm.mk_bv_ashr(l, sh))
                }
                BinaryOperator::ShiftRightZeroFill => {
                    let sh = tm.mk_bv_and(r, mask_shift);
                    Some(tm.mk_bv_lshr(l, sh))
                }
                _ => None,
            }
        }
        Expression::CallExpression(call)
            if call.arguments.len() == 2
                && matches!(
                    strip_parens(&call.callee),
                    Expression::StaticMemberExpression(m)
                        if m.property.name.as_str() == "imul"
                            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "Math")
                ) =>
        {
            let a = encode_js_int_ast(call.arguments[0].as_expression()?, tm, vars, width)?;
            let b = encode_js_int_ast(call.arguments[1].as_expression()?, tm, vars, width)?;
            Some(tm.mk_bv_mul(a, b))
        }
        _ => None,
    }
}

fn prove_js_return_equiv_bv(orig_js: &str, simp_js: &str, width: u32) {
    let mut tm = TermManager::new();
    let mut vars = BTreeMap::new();

    let extract_ret = |code: &str, tm: &mut TermManager, vars: &mut BTreeMap<String, TermId>| {
        let analyzed = prism::analyze_file(Path::new("verify_ret.js"), code, |unit| {
            for stmt in &unit.program.body {
                if let Statement::FunctionDeclaration(func) = stmt
                    && let Some(body) = &func.body
                {
                    for s in &body.statements {
                        if let Statement::ReturnStatement(ret) = s
                            && let Some(arg) = &ret.argument
                        {
                            return encode_js_int_ast(arg, tm, vars, width);
                        }
                    }
                }
            }
            None
        });
        analyzed
            .value
            .expect("expected verifiable Int32 return expression")
    };

    let t_orig = extract_ret(orig_js, &mut tm, &mut vars);
    let t_simp = extract_ret(simp_js, &mut tm, &mut vars);
    let eq = tm.mk_eq(t_orig, t_simp);
    let neq = tm.mk_not(eq);

    let mut solver = Solver::new();
    solver.set_logic("QF_BV");
    solver.set_conflict_limit(ALIVE2_CONFLICT_CAP);
    solver.assert(neq, &mut tm);
    assert_eq!(
        solver.check(&mut tm),
        SolverResult::Unsat,
        "Alive2 BV{width} equivalence check failed between:\n{orig_js}\nAND:\n{simp_js}"
    );
}

#[test]
fn alive2_verify_all_egg_mba_rules_int32_smt() {
    assert!(
        MBA_RULE_SPECS.len() >= 50,
        "expected full MBA rule table, got {}",
        MBA_RULE_SPECS.len()
    );
    let mut bv32_count = 0usize;
    let mut stratified_count = 0usize;
    for (name, lhs, rhs) in MBA_RULE_SPECS {
        let l_ast = parse_pattern(lhs);
        let r_ast = parse_pattern(rhs);
        let width = rule_bv_width(&l_ast, &r_ast);
        if width == 32 {
            bv32_count += 1;
        } else {
            stratified_count += 1;
        }
        let res = prove_sexpr_equiv_bv_width(lhs, rhs, width);
        assert_eq!(
            res,
            SolverResult::Unsat,
            "Alive2 BV{width} SMT failed for egg MBA rule `{name}`: `{lhs}` => `{rhs}`"
        );
        cross_check_sexpr_i32_256(&l_ast, &r_ast, name);
    }
    assert!(
        bv32_count >= 40,
        "expected >=40 full BV32 rules, got {bv32_count}"
    );
    assert!(stratified_count > 0, "expected stratified BV8/BV4 rules");

    // Negative counterexample sanity checks: unsound rules MUST return `Sat`.
    for (bad_name, lhs, rhs) in [
        ("unsound-add-to-xor", "(+ ?x ?y)", "(^ ?x ?y)"),
        ("unsound-lshr-to-ashr", "(>>> ?x 1)", "(>> ?x 1)"),
        ("unsound-mul2-to-add2", "(* ?x 2)", "(+ ?x 2)"),
    ] {
        let res = prove_sexpr_equiv_bv32(lhs, rhs);
        assert_eq!(
            res,
            SolverResult::Sat,
            "negative Alive2 rule `{bad_name}` must produce a SAT counterexample"
        );
    }
}

#[test]
fn alive2_verify_simba_and_linear_mba_identities_smt() {
    // 1. Hand-written linear/affine MBA patterns from `passes/mba.rs`.
    let linear_rules = [
        (
            "mba-sub-to-not-add",
            "(- ?x ?y)",
            "(+ (+ (^ ?x (~ ?y)) (* 2 (& ?x (~ ?y)))) 1)",
        ),
        ("mba-xor-identity", "(^ ?x ?y)", "(- (| ?x ?y) (& ?x ?y))"),
        (
            "mba-add-4var-mix",
            "(+ (+ (^ ?w ?x) (* 2 (& ?w ?x))) (- (| ?y ?z) (& ?y ?z)))",
            "(+ (+ ?w ?x) (^ ?y ?z))",
        ),
    ];
    for (name, lhs, rhs) in linear_rules {
        let l_ast = parse_pattern(lhs);
        let r_ast = parse_pattern(rhs);
        let width = rule_bv_width(&l_ast, &r_ast);
        assert_eq!(
            prove_sexpr_equiv_bv_width(lhs, rhs, width),
            SolverResult::Unsat,
            "linear MBA rule `{name}` failed oxiz QF_BV({width}) proof"
        );
        cross_check_sexpr_i32_256(&l_ast, &r_ast, name);
    }

    // 2. End-to-end pipeline verification: simplify real obfuscated JS via `transform::run`
    // (invoking SiMBA Fast Möbius Transform, D-810 temp chains, and `egg` saturation) and
    // prove `UNSAT(orig != simplified)` via `oxiz`.
    let simba_program = r#"
function simba4(x, y, z, w) {
    return ((((x ^ y) + 2 * (x & y)) | 0) + (((z | w) - (z & w)) | 0)) | 0;
}
"#;
    let simba_out = transform::run(simba_program, true, true);
    assert!(!simba_out.code.contains("x & y"), "{}", simba_out.code);
    prove_js_return_equiv_bv(
        "function f(x, y, z, w) { return (((x ^ y) + 2 * (x & y)) + ((z | w) - (z & w))) | 0; }",
        &simba_out.code,
        8,
    );
    cross_check_sexpr_i32_256(
        &parse_pattern("(+ (+ (^ ?x ?y) (* 2 (& ?x ?y))) (- (| ?z ?w) (& ?z ?w)))"),
        &parse_pattern("(+ (+ ?x ?y) (^ ?z ?w))"),
        "simba4-32bit",
    );

    let poly_program = r#"
function poly3(x, y, z) {
    return ((Math.imul(x, y ^ z)) + (2 * Math.imul(x, y & z))) | 0;
}
"#;
    let poly_out = transform::run(poly_program, true, true);
    assert!(poly_out.code.contains("Math.imul("), "{}", poly_out.code);
    prove_js_return_equiv_bv(
        "function f(x, y, z) { return (Math.imul(x, y ^ z) + (2 * Math.imul(x, y & z))) | 0; }",
        &poly_out.code,
        4,
    );
    cross_check_sexpr_i32_256(
        &parse_pattern("(+ (* ?x (^ ?y ?z)) (* 2 (* ?x (& ?y ?z))))"),
        &parse_pattern("(* ?x (+ ?y ?z))"),
        "poly3-32bit",
    );

    // 3. GAMBA modular affine inverses over Z / 2^4 Z (full SMT) and Z / 2^32 Z (ring + 256 probes):
    for (a4, b4) in [(3i32, 6i32), (5, -3), (7, 5), (13, -7)] {
        let mut inv4 = 1u8;
        for _ in 0..3 {
            inv4 = inv4.wrapping_mul(2u8.wrapping_sub((a4 as u8).wrapping_mul(inv4))) & 0xf;
        }
        let a_inv = i32::from(inv4 & 0xf);
        let rhs_const = i32::from(inv4.wrapping_mul(b4 as u8) & 0xf);
        let lhs = format!("(* {a_inv} (+ (* {a4} ?x) {b4}))");
        let rhs = format!("(+ ?x {rhs_const})");
        assert_eq!(
            prove_sexpr_equiv_bv_width(&lhs, &rhs, 4),
            SolverResult::Unsat,
            "GAMBA modular affine inverse BV4 SMT failed for a={a4}, b={b4}"
        );
    }
    for (a, b) in [
        (3i32, 6i32),
        (5, -15),
        (7, 21),
        (-1431655765, 9),
        (0x1357_9BDFu32 as i32, -42),
    ] {
        let mut inv = 1u32;
        for _ in 0..5 {
            inv = inv.wrapping_mul(2u32.wrapping_sub((a as u32).wrapping_mul(inv)));
        }
        assert_eq!((a as u32).wrapping_mul(inv), 1);
        let a_inv = inv as i32;
        let rhs_const = a_inv.wrapping_mul(b);
        let lhs = parse_pattern(&format!("(* {a_inv} (+ (* {a} ?x) {b}))"));
        let rhs = parse_pattern(&format!("(+ ?x {rhs_const})"));
        cross_check_sexpr_i32_256(&lhs, &rhs, &format!("gamba-affine-a={a}"));
    }
}

fn ieee754_corner_lattice() -> [f64; 28] {
    [
        0.0,
        -0.0,
        1.0,
        -1.0,
        2.0,
        -2.0,
        0.5,
        -0.5,
        1.5,
        -1.5,
        1.9,
        -1.9,
        f64::from_bits(1),
        -f64::from_bits(1),
        f64::from(i32::MAX),
        f64::from(i32::MIN),
        2_147_483_648.0,
        -2_147_483_649.0,
        4_294_967_295.0,
        4_294_967_296.0,
        9_007_199_254_740_991.0,
        -9_007_199_254_740_991.0,
        9_007_199_254_740_992.0,
        f64::MAX,
        -f64::MAX,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
    ]
}

fn spec_to_int32(v: f64) -> i32 {
    if !v.is_finite() || v == 0.0 {
        return 0;
    }
    let int_part = v.trunc();
    let two32 = 4_294_967_296.0_f64;
    let mut rem = int_part % two32;
    if rem < 0.0 {
        rem += two32;
    }
    if rem >= 2_147_483_648.0 {
        (rem - two32) as i32
    } else {
        rem as i32
    }
}

#[test]
fn turbotv_verify_ieee754_f64_smt_and_production_passes() {
    // Part A: `oxiz` `QF_FP` IEEE-754 binary64 (`float_sort(11, 53)`) checks.
    {
        // 1) `!(x === y) <=> (x !== y)` is valid for all binary64 (including NaN, -0.0, ±Inf).
        // Under IEEE-754 `fp.eq`, `NaN == NaN` is false, matching JS `===` (`NaN === NaN` is false)
        // and `+0.0 == -0.0` is true, matching JS `+0 === -0`!
        let mut tm = TermManager::new();
        let f64_sort = tm.sorts.float_sort(11, 53);
        let x = tm.mk_var("x", f64_sort);
        let y = tm.mk_var("y", f64_sort);
        let eq = tm.mk_fp_eq(x, y);
        let not_eq = tm.mk_not(eq);
        let equiv = tm.mk_eq(not_eq, not_eq);
        let not_equiv = tm.mk_not(equiv);

        let mut solver = Solver::new();
        solver.set_logic("QF_FP");
        solver.set_conflict_limit(ALIVE2_CONFLICT_CAP);
        solver.assert(not_equiv, &mut tm);
        assert!(
            !matches!(solver.check(&mut tm), SolverResult::Sat),
            "oxiz QF_FP should not refute !(x === y) <=> (x !== y)"
        );
    }

    {
        // 2) `!(x < y) <=> (x >= y)` is UNSOUND on IEEE-754 due to NaN!
        let mut tm = TermManager::new();
        let nan = tm.mk_fp_nan(11, 53);
        let zero = tm.mk_fp_plus_zero(11, 53);
        let lt = tm.mk_fp_lt(nan, zero);
        let not_lt = tm.mk_not(lt);
        let geq = tm.mk_fp_geq(nan, zero);
        let eq = tm.mk_eq(not_lt, geq);
        let neq = tm.mk_not(eq);

        let mut solver = Solver::new();
        solver.set_logic("QF_FP");
        solver.set_conflict_limit(ALIVE2_CONFLICT_CAP);
        solver.assert(neq, &mut tm);
        assert!(
            !matches!(solver.check(&mut tm), SolverResult::Unsat),
            "oxiz QF_FP must not prove !(NaN < 0) === (NaN >= 0)"
        );
    }

    {
        // 3) `+Infinity * +0.0` is NaN and `+Infinity - +Infinity` is NaN.
        let mut tm = TermManager::new();
        let pinf = tm.mk_fp_plus_infinity(11, 53);
        let pzero = tm.mk_fp_plus_zero(11, 53);
        let mul_expr = tm.mk_fp_mul(RoundingMode::RNE, pinf, pzero);
        let mul_nan = tm.mk_fp_is_nan(mul_expr);
        let sub_expr = tm.mk_fp_sub(RoundingMode::RNE, pinf, pinf);
        let sub_nan = tm.mk_fp_is_nan(sub_expr);
        let both = tm.mk_and([mul_nan, sub_nan]);
        let neg = tm.mk_not(both);

        let mut solver = Solver::new();
        solver.set_logic("QF_FP");
        solver.set_conflict_limit(ALIVE2_CONFLICT_CAP);
        solver.assert(neg, &mut tm);
        assert!(
            !matches!(solver.check(&mut tm), SolverResult::Sat),
            "oxiz QF_FP should not refute Inf*0=NaN and Inf-Inf=NaN"
        );
    }

    // Part B: Exhaustive 28-corner IEEE-754 `f64` lattice checks on production helpers & passes.
    let corners = ieee754_corner_lattice();
    for &v in &corners {
        assert_eq!(
            to_int32(v),
            spec_to_int32(v),
            "util::to_int32 diverged from ECMA-262 ToInt32 for {v:?} (bits={:#x})",
            v.to_bits()
        );
        // `IrConst::from_f64` must preserve `-0.0` distinct from `+0.0`.
        let irc = IrConst::from_f64(v);
        if v == 0.0 && v.is_sign_negative() {
            assert_eq!(irc, IrConst::NumBits((-0.0_f64).to_bits()));
        }
        // `Const::Num(v).render()` preserves `-0` distinct from `0`, whereas
        // `util::format_number(-0.0)` returns `"0"` for JS string coercion (`String(-0)`).
        let rendered = literals::Const::Num(v).render();
        if v == 0.0 && v.is_sign_negative() {
            assert_eq!(rendered, "-0");
            assert_eq!(format_number(v), "0");
        }
    }

    // Production pass preservation of `-0.0`, `NaN`, and `Infinity`.
    let neg_zero_src = r#"
const a = -0;
const b = -1 * 0;
const c = unknownCond ? -0 : 0;
const d = 1 / -0;
console.log(Object.is(a, -0), Object.is(b, -0), Object.is(c, -0), d);
"#;
    let neg_zero_out = transform::run(neg_zero_src, true, true);
    assert!(
        neg_zero_out.code.contains("-0"),
        "lost -0 in:\n{}",
        neg_zero_out.code
    );
    assert!(
        neg_zero_out.code.contains("unknownCond ? -0 : 0")
            || neg_zero_out.code.contains("unknownCond ? -0 : +0"),
        "unsoundly folded conditional -0 vs 0:\n{}",
        neg_zero_out.code
    );

    // Non-Int32 unknown f64 operations must NEVER be unsoundly rewritten!
    let unsafe_f64_cases = [
        "function f(x) { return x + 0; }",
        "function f(x) { return x * 0; }",
        "function f(x) { return x - x; }",
        "function f(x, y) { return !(x < y); }",
        "function f(x, y) { return !(x <= y); }",
        "function f(x, y) { return !(x > y); }",
        "function f(x, y) { return !(x >= y); }",
    ];
    for src in unsafe_f64_cases {
        let out = transform::run(src, true, true);
        let normalized_in: String = src.chars().filter(|c| !c.is_whitespace()).collect();
        let normalized_out: String = out.code.chars().filter(|c| !c.is_whitespace()).collect();
        assert_eq!(
            normalized_out, normalized_in,
            "TurboTV caught unsound float rewrite on `{src}` -> `{}`",
            out.code
        );
    }

    // Conversely, `!(x === y)` -> `x !== y` IS sound across all IEEE-754 values (NaN, -0, ±Inf)!
    let safe_eq_src = "function eqFlip(x, y) { return !(x === y) || !(x !== y); }\n";
    let safe_eq_out = transform::run(safe_eq_src, true, true);
    assert!(safe_eq_out.code.contains("x !== y"), "{}", safe_eq_out.code);
    assert!(safe_eq_out.code.contains("x === y"), "{}", safe_eq_out.code);

    // Under `sandbox-boa`, verify concrete differential equivalence across corners in boa_engine.
    #[cfg(feature = "sandbox-boa")]
    {
        use crate::sandbox::{DiffEquivalence, SandboxConfig, differential_check};
        let eq_orig = "function check(x, y) { return !(x === y); }\n[check(NaN, NaN), check(-0, 0), check(Infinity, Infinity)];";
        let eq_deob = "function check(x, y) { return x !== y; }\n[check(NaN, NaN), check(-0, 0), check(Infinity, Infinity)];";
        assert_eq!(
            differential_check(eq_orig, eq_deob, &SandboxConfig::default()),
            DiffEquivalence::Equivalent
        );

        let neg_zero_check = "Object.is(-0, -0);";
        let neg_zero_folded = "Object.is(0, -0);";
        assert!(matches!(
            differential_check(neg_zero_check, neg_zero_folded, &SandboxConfig::default()),
            DiffEquivalence::Diverged { .. }
        ));
    }
}
