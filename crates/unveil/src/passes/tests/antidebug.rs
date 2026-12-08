use crate::transform::run;

#[test]
fn removes_a_self_defending_payload() {
    let source = r#"
const guard = function () {
let armed = true;
return function (owner, callback) {
    const result = armed ? function () {
        if (callback) return callback.apply(owner, arguments);
    } : function () {};
    return armed = false, result;
};
}();
const check = guard(this, function () {
return check.toString().search("(((.+)+)+)+$").toString().constructor(check).search("(((.+)+)+)+$");
});
check();
console.log("alive");
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("(((.+)+)+)+$"), "{}", outcome.code);
    assert!(!outcome.code.contains("check();"), "{}", outcome.code);
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
    assert_eq!(outcome.stats.antidebug, 2);
}

#[test]
fn clears_a_payload_body_inside_a_live_factory() {
    // A self-defending branch can be injected into a factory that the
    // program still uses. Deleting the local that holds the branch would
    // leave `return armed = false, result` pointing at a missing binding.
    let source = r#"
const guard = function () {
let armed = true;
return function (owner, callback) {
    const result = armed ? function () {
        if (callback) {
            const value = callback.apply(owner, arguments);
            return callback = null, value;
        }
    } : function () {};
    return armed = false, result;
};
}();
const check = guard(this, function () {
return check.toString().search("(((.+)+)+)+$");
});
console.log(typeof guard, "alive");
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
    assert!(outcome.code.contains("alive"), "{}", outcome.code);
    assert!(outcome.code.contains("armed = false"), "{}", outcome.code);
    assert!(outcome.code.contains("return result"), "{}", outcome.code);
}

#[test]
fn keeps_a_live_callback_carrying_an_injected_probe_copy() {
    // The obfuscator copies its probe object into ordinary callbacks. The
    // callback is the program, not the payload; only a statement that
    // installs or immediately invokes a probe function may be removed.
    let source = r#"
process.stdin.on("data", function (chunk) {
const markers = { probe: "(((.+)+)+)+$", arity: "function *\\( *\\)" };
console.log(chunk.toString().trim(), markers.probe.length);
});
process.stdin.resume();
"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("process.stdin.on"),
        "{}",
        outcome.code
    );
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
    assert!(
        outcome.code.contains("process.stdin.resume"),
        "{}",
        outcome.code
    );
}

#[test]
fn removes_a_payload_identified_by_shape_alone() {
    // Once the string array is decoded, the probe strings are gone; the
    // callback detach and the forwarded `arguments` are what remain.
    let source = r#"
const guard = function () {
let armed = true;
return function (owner, callback) {
    const result = armed ? function () {
        if (callback) {
            const value = callback.apply(owner, arguments);
            return callback = null, value;
        }
    } : function () {};
    return armed = false, result;
};
}();
console.log("alive");
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("callback.apply"), "{}", outcome.code);
    assert!(!outcome.code.contains("const guard"), "{}", outcome.code);
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
}

#[test]
fn keeps_a_program_handler_that_contains_the_payload() {
    // The payload binding is referenced only inside the handler's return
    // path. Cutting the statement would delete the whole program.
    let source = r#"
process.stdin.setEncoding("utf8"), process.stdin.on("data", function (chunk) {
if (flag !== other) console.log("YES");
else {
    var payload = decode ? function () {
        const value = object[helper(1)](callback, arguments);
        return callback = null, value;
    } : function () {};
    return done = false, payload;
}
});
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.contains("callback = null"),
        "{}",
        outcome.code
    );
    assert!(
        outcome.code.contains("process.stdin.on"),
        "{}",
        outcome.code
    );
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
}

#[test]
fn keeps_a_method_with_an_injected_detach_branch() {
    // The detach branch is injected into ordinary methods; removing the
    // enclosing statement would take the method's live return with it.
    let source = r#"
const counter = {
inc() {
    if (probe !== key) {
        if (armed) {
            const value = object[helper()](callback, arguments);
            return callback = null, value;
        }
    } else return count += 1, count;
},
get() { return count; },
};
"#;
    let outcome = run(source, true, true);
    assert!(outcome.code.contains("count += 1"), "{}", outcome.code);
    assert!(outcome.code.contains("return count"), "{}", outcome.code);
    assert!(outcome.code.contains("inc()"), "{}", outcome.code);
    assert!(outcome.code.contains("get()"), "{}", outcome.code);
}

#[test]
fn keeps_user_calls_sharing_a_sequence_with_the_payload() {
    // Legacy single-line output: the payload call and the program live in
    // one comma expression, so only the payload item may be cut.
    let source = r#"var guard=function(){var armed=true;return function(owner,callback){var result=armed?function(){if(callback)return callback.apply(owner,arguments);}:function(){};return armed=false,result;};}(),check=guard(this,function(){return check.toString().search("(((.+)+)+)+$");});check(),process.stdin.resume(),process.stdin.on("data",function(chunk){console.log(chunk);});"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("(((.+)+)+)+$"), "{}", outcome.code);
    assert!(outcome.code.contains("process.stdin"), "{}", outcome.code);
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
}

#[test]
fn keeps_an_ordinary_regex_test() {
    let source = r#"
function looksLikeDebugger(value) {
return new RegExp("function *\\( *\\)").test(value);
}
console.log(looksLikeDebugger("function () {}"));
"#;
    let outcome = run(source, true, true);
    assert!(
        outcome.code.contains("looksLikeDebugger"),
        "{}",
        outcome.code
    );
    assert_eq!(outcome.stats.antidebug, 0);
}

#[test]
fn neutralises_a_debug_protection_class() {
    let source = r#"
function decode(index) {
const cache = function (owner) {
    this.owner = owner;
    this.state = [1, 0, 0];
    this.label = function () { return "newState"; };
    this.first = "\\w+ *\\(\\) *{\\w+ *";
    this.second = "['|\"].+['|\"];? *}";
};
cache.prototype.check = function () {
    const pattern = new RegExp(this.first + this.second);
    return pattern.test(this.label.toString());
};
cache.prototype.loop = function (owner) {
    for (let i = 0, n = this.state.length; i < n; i++) {
        this.state.push(Math.round(Math.random())), n = this.state.length;
    }
    return owner(this.state[0]);
};
new cache(decode).check(), index = decode.cache[index] = "value";
return index;
}
console.log(decode(0));
"#;
    let outcome = run(source, true, true);
    assert!(!outcome.code.contains("new cache"), "{}", outcome.code);
    assert!(outcome.code.contains("(0)"), "{}", outcome.code);
    // Construction, two prototype assignments, and the dead declaration.
    assert_eq!(outcome.stats.antidebug, 4);
}

#[test]
fn keeps_module_wrapper_iife_containing_innerwidth_and_defineproperty() {
    let source = r#"
(function(module, exports, require) {
  const w = window.innerWidth;
  const ow = window.outerWidth;
  console.log(w, ow);
  Object.defineProperty(exports, "ok", { get: function() { return 1; } });
})(module, module.exports, require);
"#;
    let outcome = run(source, true, true);
    assert!(
        !outcome.code.trim().is_empty(),
        "module wrapper must not be deleted"
    );
    assert!(outcome.code.contains("innerWidth"), "{}", outcome.code);
    assert!(outcome.code.contains("console.log"), "{}", outcome.code);
    assert!(
        outcome.code.contains("Object.defineProperty"),
        "{}",
        outcome.code
    );
}
