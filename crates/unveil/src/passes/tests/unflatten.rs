use crate::transform::run;

/// Removes whitespace so assertions do not depend on printer indentation.
fn compact(code: &str) -> String {
    code.chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

#[test]
fn unflattens_split_dispatcher() {
    let source = r#"
function f(a) {
  var order = "0|2|1".split("|");
  var i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
  case "2": a -= 3; break;
}
  }
  return a;
}
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("a += 1"), "{}", outcome.code);
    assert!(!outcome.code.contains("while"), "{}", outcome.code);
    assert!(
        !compact(&outcome.code).contains("switch"),
        "{}",
        outcome.code
    );
    assert!(outcome.stats.unflattened >= 1, "{}", outcome.code);
}

#[test]
fn unflattens_array_dispatcher_in_dispatch_order() {
    let source = r#"
function f(a) {
  var order = ["0", "2", "1"];
  var i = 0;
  while (true) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "2": a -= 3; break;
  case "1": a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(source, true, true);
    let code = compact(&outcome.code);
    let first = code.find("a+=1").unwrap_or_else(|| panic!("{code}"));
    let second = code.find("a-=3").unwrap_or_else(|| panic!("{code}"));
    let third = code.find("a*=2").unwrap_or_else(|| panic!("{code}"));
    assert!(first < second && second < third, "{code}");
    assert!(!code.contains("switch"), "{code}");
    assert!(!code.contains("while"), "{code}");
    assert_eq!(outcome.stats.unflattened, 1, "{code}");
}

#[test]
fn unflattens_numeric_array_dispatcher() {
    let source = r#"
function f(a) {
  var order = [0, 2, 1];
  var i = 0;
  while (true) {
switch (order[i++]) {
  case 0: a += 1; break;
  case 2: a -= 3; break;
  case 1: a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(source, true, true);
    let code = compact(&outcome.code);
    let first = code.find("a+=1").unwrap_or_else(|| panic!("{code}"));
    let second = code.find("a-=3").unwrap_or_else(|| panic!("{code}"));
    let third = code.find("a*=2").unwrap_or_else(|| panic!("{code}"));
    assert!(first < second && second < third, "{code}");
    assert!(!code.contains("switch"), "{code}");
    assert!(!code.contains("while"), "{code}");
    assert_eq!(outcome.stats.unflattened, 1, "{code}");
}

#[test]
fn refuses_mutated_or_non_literal_dispatcher() {
    let mutated = r#"
function f(a) {
  var order = "0|2|1".split("|");
  order = getOrder();
  var i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
  case "2": a -= 3; break;
}
  }
  return a;
}
"#;
    let outcome = run(mutated, true, true);
    assert!(outcome.code.contains("while"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
    assert!(
        outcome.issues.iter().any(|issue| issue.kind == "unflatten"),
        "{:?}",
        outcome.issues
    );

    let non_literal = r#"
function f(a) {
  var order = getOrder();
  var i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(non_literal, true, true);
    assert!(outcome.code.contains("while"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
    assert!(
        outcome.issues.iter().any(|issue| issue.kind == "unflatten"),
        "{:?}",
        outcome.issues
    );
}

#[test]
fn refuses_duplicate_or_missing_cases() {
    let duplicate = r#"
function f(a) {
  var order = "0|1".split("|");
  var i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "0": a += 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(duplicate, true, true);
    assert!(outcome.code.contains("while"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
    assert!(
        outcome.issues.iter().any(|issue| issue.kind == "unflatten"),
        "{:?}",
        outcome.issues
    );

    let missing = r#"
function f(a) {
  var order = "0|1|2".split("|");
  var i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(missing, true, true);
    assert!(outcome.code.contains("while"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
    assert!(
        outcome.issues.iter().any(|issue| issue.kind == "unflatten"),
        "{:?}",
        outcome.issues
    );
}

#[test]
fn refuses_prefix_increment_dispatcher() {
    let source = r#"
function f(a) {
  var order = "0|1".split("|");
  var i = 0;
  while (i < order.length) {
switch (order[++i]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("while"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
}

#[test]
fn unflattens_const_order_dispatcher() {
    let source = r#"
function f(a) {
  const order = "1|0".split("|");
  let i = 0;
  while (i < order.length) {
switch (order[i++]) {
  case "0": a += 1; break;
  case "1": a *= 2; break;
}
  }
  return a;
}
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("switch"), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 1, "{}", outcome.code);
    assert!(
        outcome.code.find("a *= 2").unwrap() < outcome.code.find("a += 1").unwrap(),
        "{}",
        outcome.code
    );
}

#[test]
fn leaves_plain_code_unchanged() {
    let source = "function f(a) { var i = 0; while (i < 3) { a += i; i++; } return a; }";
    let outcome = run(source, true, true);
    assert_eq!(compact(&outcome.code), compact(source), "{}", outcome.code);
    assert_eq!(outcome.stats.unflattened, 0, "{}", outcome.code);
}

#[test]
fn unrolls_closure_array_state_trampoline() {
    let source = r#"
function build(x, y) {
  var r_2, r_3, r_4;
  var arr3 = [];
  var a_0 = 0;
  for (
    arr3[0] = function() {
      r_2 = [x + 1];
      a_0 = 1;
    },
    arr3[1] = function() {
      r_3 = [y * 2];
      a_0 = 2;
    };
    a_0 !== 2;
  ) {
    arr3[a_0]();
  }
  r_4 = [r_2, r_3];
  return r_4;
}
console.log(JSON.stringify(build(4, 5)));
"#;
    let outcome = run(source, true, true);
    let code = compact(&outcome.code);
    assert!(!code.contains("arr3"), "{}", outcome.code);
    assert!(!code.contains("a_0"), "{}", outcome.code);
    assert!(code.contains("r_2=[x+1]"), "{}", outcome.code);
    assert!(code.contains("r_3=[y*2]"), "{}", outcome.code);
    assert!(outcome.stats.unflattened >= 1, "{}", outcome.code);
}
