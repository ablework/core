use crate::transform::run;

#[test]
fn lifts_sp_indexed_stack_vm_with_triton_junk_slice_and_mba_handler() {
    let src = r#"
function f(x, y) {
    var code = [0, x, 0, y, 1, 2];
    var stack = [];
    var ip = 0;
    var sp = 0;
    while (true) {
        var op = code[ip++];
        if (op === undefined) break;
        switch (op) {
            case 0:
                stack[sp++] = code[ip++];
                break;
            case 1: {
                var _junk = 99 ^ 12;
                var b = stack[--sp];
                var a = stack[--sp];
                stack[sp++] = (a ^ b) + 2 * (a & b);
                break;
            }
            case 2:
                return stack[--sp];
        }
    }
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("while"),
        "VM loop should be eliminated:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("switch"),
        "switch dispatch should be gone:\n{}",
        out.code
    );
    assert!(
        out.code.contains("return"),
        "must lift return:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("_junk"),
        "junk vars must be stripped:\n{}",
        out.code
    );
}

#[test]
fn lifts_function_table_dispatch_vm_and_consts_pool() {
    let src = r#"
function greet(obj) {
    var code = [0, obj, 1, 0, 2];
    var consts = ["name"];
    var stack = [];
    var ip = 0;
    var ops = [
        function () { stack.push(code[ip++]); },
        function () { var k = consts[code[ip++]]; var o = stack.pop(); stack.push(o[k]); },
        function () { return stack.pop(); }
    ];
    while (ip < code.length) {
        var op = code[ip++];
        var res = ops[op]();
        if (op === 2) return res;
    }
}
"#;
    // Direct dispatch syntax `ops[code[ip++]]()`
    let direct_src = src.replace(
        "var op = code[ip++];\n        var res = ops[op]();\n        if (op === 2) return res;",
        "ops[code[ip++]]();",
    );
    let out = run(&direct_src, true, true);
    assert!(
        !out.code.contains("ops["),
        "function table dispatch should lift:\n{}",
        out.code
    );
    assert!(
        out.code.contains("return obj[\"name\"]") || out.code.contains("return obj.name"),
        "must recover property read:\n{}",
        out.code
    );
}

#[test]
fn lifts_boot_time_xor_decrypted_bytecode_vm() {
    // Plaintext bytecode: [0, x, 0, 42, 1, 2] -> XOR 0x55 = [85, <non-int?>...]
    // Pure integer bytecode: [0, 10, 0, 32, 1, 2] ^ 0x55 = [85, 95, 85, 117, 84, 87]
    let src = r#"
function compute() {
    var enc = [85, 95, 85, 117, 84, 87];
    var code = [];
    for (var i = 0; i < enc.length; i++) {
        code.push(enc[i] ^ 85);
    }
    var stack = [];
    var ip = 0;
    while (ip < code.length) {
        switch (code[ip++]) {
            case 0: stack.push(code[ip++]); break;
            case 1: { var b = stack.pop(); var a = stack.pop(); stack.push(a + b); break; }
            case 2: return stack.pop();
            case 3: { var x = stack.pop(); stack.push(-x); break; }
        }
    }
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("enc"),
        "encrypted array should be removed:\n{}",
        out.code
    );
    assert!(
        out.code.contains("42"),
        "should decrypt & constant-fold 10 + 32 = 42:\n{}",
        out.code
    );
}

#[test]
fn lifts_looping_register_vm_via_pushan_and_ramsey_structurer() {
    // sum = 0; i = n; while (i > 0) { sum += i; i -= 1; } return sum;
    // Opcodes:
    // 0: LoadImm (d, v)
    // 1: Add (d, a, b)
    // 2: Sub (d, a, b)
    // 3: JumpIfFalse (r, target)  [if !regs[r] ip = target]
    // 4: Jump (target)
    // 5: Return (r)
    // Layout:
    // 0:  0, 0, 0      -> r0 = 0 (sum)
    // 3:  0, 1, n      -> r1 = n (i)
    // 6:  0, 2, 1      -> r2 = 1
    // 9:  3, 1, 21     -> if (!r1) goto 21
    // 12: 1, 0, 0, 1   -> r0 = r0 + r1
    // 16: 2, 1, 1, 2   -> r1 = r1 - r2
    // 20: 4, 9         -> goto 9
    // 22: (wait: 20 is 2 words, so exit is 22! Let's fix jump target to 22)
    let src = r#"
function sumTo(n) {
    var code = [0, 0, 0, 0, 1, n, 0, 2, 1, 3, 1, 22, 1, 0, 0, 1, 2, 1, 1, 2, 4, 9, 5, 0];
    var regs = [];
    var ip = 0;
    while (ip < code.length) {
        switch (code[ip++]) {
            case 0: { var d = code[ip++]; regs[d] = code[ip++]; break; }
            case 1: { var d = code[ip++], a = code[ip++], b = code[ip++]; regs[d] = regs[a] + regs[b]; break; }
            case 2: { var d = code[ip++], a = code[ip++], b = code[ip++]; regs[d] = regs[a] - regs[b]; break; }
            case 3: { var s = code[ip++], t = code[ip++]; if (!regs[s]) ip = t; break; }
            case 4: { var t = code[ip++]; ip = t; break; }
            case 5: { return regs[code[ip++]]; }
        }
    }
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("switch"),
        "looping register VM should devirtualize:\n{}",
        out.code
    );
    assert!(
        !out.code.contains("code["),
        "bytecode dispatch should be gone:\n{}",
        out.code
    );
    assert!(
        out.code.contains("while") || out.code.contains("do {"),
        "Pushan + Ramsey must reconstruct loop:\n{}",
        out.code
    );
    assert!(
        out.code.contains("return"),
        "must preserve return:\n{}",
        out.code
    );
}

#[test]
fn lifts_looping_stack_vm_via_pushan_and_ramsey_structurer() {
    // Computes sum(0..n) on an empty-at-loop-header stack using `sp`-carried locals `_s0, _s1`:
    // Pre-init: Push n (at _s0), Push 0 (acc at _s1)? Easier: keep depth 2 at loop header!
    // Stack bottom-to-top before loop header (ip 4): [_s0 = acc, _s1 = i]
    // Wait: loop header tests top of stack (pops i, pushes ...). Simpler: store only `acc` & counter via Dup?
    // Even simpler cleanly balanced stack loop:
    // 0: PushImm 0     -> stack: [0] (_s0)
    // 2: PushImm n     -> stack: [0, n] (_s0, _s1)
    // 4 (hdr): Dup     -> [acc, i, i]
    // 5: JumpIfFalse 16 -> [acc, i]
    // 8: Add           -> Wait: Add pops i, acc -> [acc+i] (depth 1). Need i-1 too!
    // Let's keep 3 ops clean or test straight-line diamond/merge via Pushan!
    // Better: 1-slot loop countdown `while (x) { x = x - 1; } return x;` -> depth 1 at header (4)!
    // 0: PushImm x     -> [x]
    // 2 (hdr): Dup     -> [x, x]
    // 3: JumpIfFalse 10 -> [x]
    // 6: PushImm 1     -> [x, 1]
    // 8: Sub           -> [x - 1]
    // 9: Jump 2        -> goto 2 (depth 1!)
    // 11 (target is 11): Return
    // Check indices:
    // 0: 0 (PushImm), 1: x
    // 2: 2 (Dup)
    // 3: 3 (Jz), 4: 10
    // 5: 0 (PushImm), 6: 1
    // 7: 1 (Sub)
    // 8: 4 (Jump), 9: 2
    // 10: 5 (Return)
    let src = r#"
function countdown(x) {
    var code = [0, x, 2, 3, 10, 0, 1, 1, 4, 2, 5];
    var stack = [];
    var ip = 0;
    while (ip < code.length) {
        switch (code[ip++]) {
            case 0: stack.push(code[ip++]); break;
            case 1: { var b = stack.pop(), a = stack.pop(); stack.push(a - b); break; }
            case 2: { var v = stack[stack.length - 1]; stack.push(v); break; }
            case 3: { var t = code[ip++]; if (!stack.pop()) ip = t; break; }
            case 4: ip = code[ip++]; break;
            case 5: return stack.pop();
        }
    }
}
"#;
    let out = run(src, true, true);
    assert!(
        !out.code.contains("switch"),
        "looping stack VM should devirtualize:\n{}",
        out.code
    );
    assert!(
        out.code.contains("while") || out.code.contains("do {"),
        "Pushan + Ramsey must reconstruct loop:\n{}",
        out.code
    );
    assert!(
        out.code.contains("return"),
        "must preserve return:\n{}",
        out.code
    );
}
