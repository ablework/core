use super::super::wasm::extract_from_module;

/// Minimal valid WASM module: `(func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add)`
/// plus a `"producers"` custom section reporting `"rustc"`.
fn sample_add_rust_wasm() -> Vec<u8> {
    let mut w = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: (i32, i32) -> i32
    w.extend_from_slice(&[0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f]);
    // Function section: func 0 -> type 0
    w.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // Export section: "add" -> func 0
    w.extend_from_slice(&[0x07, 0x07, 0x01, 0x03, b'a', b'd', b'd', 0x00, 0x00]);
    // Code section: local.get 0; local.get 1; i32.add; end
    w.extend_from_slice(&[
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
    ]);
    // Custom section "producers": field "processed-by" -> ("rustc", "1.80.0")
    let mut custom_body = Vec::new();
    custom_body.push(9);
    custom_body.extend_from_slice(b"producers");
    custom_body.push(1); // 1 field
    custom_body.push(12);
    custom_body.extend_from_slice(b"processed-by");
    custom_body.push(1); // 1 value
    custom_body.push(5);
    custom_body.extend_from_slice(b"rustc");
    custom_body.push(6);
    custom_body.extend_from_slice(b"1.80.0");
    w.push(0x00);
    w.push(custom_body.len() as u8);
    w.extend_from_slice(&custom_body);
    w
}

/// WASM module with table + active elem + `call_indirect` VM dispatcher fingerprint.
fn sample_indirect_vm_wasm() -> Vec<u8> {
    let mut w = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: () -> i32
    w.extend_from_slice(&[0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f]);
    // Function section: 2 functions of type 0
    w.extend_from_slice(&[0x03, 0x03, 0x02, 0x00, 0x00]);
    // Table section: funcref, min=1
    w.extend_from_slice(&[0x04, 0x04, 0x01, 0x70, 0x00, 0x01]);
    // Export section: "vm" -> func 1
    w.extend_from_slice(&[0x07, 0x06, 0x01, 0x02, b'v', b'm', 0x00, 0x01]);
    // Element section: table 0 at offset i32.const 0, [func 0]
    w.extend_from_slice(&[0x09, 0x07, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x00]);
    // Code section:
    // func 0: i32.const 42; end (body 4 bytes)
    // func 1: i32.const 0; call_indirect type 0 table 0; end (body 7 bytes)
    w.extend_from_slice(&[
        0x0a, 0x0e, 0x02, 0x04, 0x00, 0x41, 0x2a, 0x0b, 0x07, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00,
        0x0b,
    ]);
    w
}

#[test]
fn extracts_uint8array_and_postfold_webassembly_with_toolchain_and_pseudo_decompile() {
    let wasm = sample_add_rust_wasm();
    let arr_str = wasm.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let js = format!(
        r#"
const bytes = new Uint8Array([{arr_str}]);
WebAssembly.instantiate(bytes);
"#
    );
    let mut next = 0;
    let artifacts = extract_from_module("m.js", &js, false, &mut next);
    assert_eq!(
        artifacts.len(),
        1,
        "should deduplicate Uint8Array + instantiate bytes"
    );
    let a = &artifacts[0];
    assert_eq!(a.toolchain.as_deref(), Some("rust"));
    assert!(a.entropy > 0.0);
    assert!(a.wat.contains("i32.add"));
    assert!(
        a.pseudo_decompile
            .iter()
            .any(|line| line.contains("add:") && line.contains("(arg0 + arg1)")),
        "expected pseudo-decompile summary, got: {:?}",
        a.pseudo_decompile
    );
    assert!(a.decrypted_strings.is_empty());
}

#[test]
fn fingerprints_indirect_call_dispatch_vm_wasm() {
    let wasm = sample_indirect_vm_wasm();
    let hex: String = wasm.iter().map(|b| format!("{b:02x}")).collect();
    let js = format!(r#"const w = "{hex}";"#);
    let mut next = 0;
    let artifacts = extract_from_module("vm_wasm.js", &js, false, &mut next);
    assert_eq!(artifacts.len(), 1);
    let a = &artifacts[0];
    assert!(
        a.indirect_dispatch,
        "must flag elem + call_indirect VM dispatch"
    );
    assert_eq!(a.elem_table_entries, 1);
    assert_eq!(a.indirect_call_count, 1);
}

#[cfg(feature = "wasm-eval")]
#[test]
fn wasmi_eval_decrypts_xor_linear_memory_and_halts_infinite_loop() {
    // Encrypt "https://c2.example/beacon\0" with XOR 0x55 so static data_strings sees nothing.
    let plain = b"https://c2.example/beacon\0";
    let mut enc: Vec<u8> = plain.iter().map(|&b| b ^ 0x55).collect();
    let len = enc.len() as u8;

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: () -> ()
    wasm.extend_from_slice(&[0x01, 0x04, 0x01, 0x60, 0x00, 0x00]);
    // Function section: 1 func type 0
    wasm.extend_from_slice(&[0x03, 0x02, 0x01, 0x00]);
    // Memory section: 1 page min
    wasm.extend_from_slice(&[0x05, 0x03, 0x01, 0x00, 0x01]);
    // Export section: "memory" (mem 0), "decrypt" (func 0)
    wasm.extend_from_slice(&[
        0x07, 0x14, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x07, b'd', b'e',
        b'c', b'r', b'y', b'p', b't', 0x00, 0x00,
    ]);
    // Code section: 1 local i32 (idx); loop decrypts mem[0..len] ^= 0x55
    let mut body = vec![
        0x01, 0x01, 0x7f, // 1 local i32
        0x41, 0x00, 0x21, 0x00, // i = 0
        0x03, 0x40, // loop
        0x20, 0x00, // addr = i
        0x20, 0x00, 0x2d, 0x00, 0x00, // i32.load8_u align=0 off=0
        0x41, 0xd5, 0x00, // i32.const 0x55 (signed LEB128 85 = 0xd5 0x00)
        0x73, // i32.xor
        0x3a, 0x00, 0x00, // i32.store8 align=0 off=0
        0x20, 0x00, 0x41, 0x01, 0x6a, 0x22, 0x00, // local.tee 0 (i += 1)
        0x41, len, 0x49, // i < len (i32.lt_u)
        0x0d, 0x00, // br_if 0
        0x0b, // end loop
        0x0b, // end func
    ];
    let body_len = body.len() as u8;
    let sec_len = 2 + body.len() as u8;
    wasm.push(0x0a);
    wasm.push(sec_len);
    wasm.push(0x01);
    wasm.push(body_len);
    wasm.append(&mut body);

    // Data section: active seg at offset 0
    let data_hdr_len = 1 + 3 + 1 + enc.len();
    wasm.push(0x0b);
    wasm.push((1 + data_hdr_len) as u8);
    wasm.push(0x01); // 1 segment
    wasm.push(0x00); // mem 0 active
    wasm.extend_from_slice(&[0x41, 0x00, 0x0b]); // offset 0
    wasm.push(len);
    wasm.append(&mut enc);

    let arr_str = wasm.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let js = format!("const w = new Uint8Array([{arr_str}]);");

    let mut next = 0;
    let static_only = extract_from_module("xor.js", &js, false, &mut next);
    assert_eq!(static_only.len(), 1);
    assert!(static_only[0].decrypted_strings.is_empty());

    let mut next2 = 0;
    let evaluated = extract_from_module("xor.js", &js, true, &mut next2);
    assert_eq!(evaluated.len(), 1);
    assert!(
        evaluated[0]
            .decrypted_strings
            .iter()
            .any(|s| s == "https://c2.example/beacon"),
        "wasmi eval must recover decrypted XOR string, got: {:?}",
        evaluated[0].decrypted_strings
    );

    // Verify infinite-loop WASM module halts safely via OutOfFuel.
    let spin_wasm: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60, 0x00,
        0x00, // type () -> ()
        0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // memory 1 page
        // export "memory" + "spin"
        0x07, 0x11, 0x02, 0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x04, b's', b'p',
        b'i', b'n', 0x00, 0x00, // code: loop br 0 end end
        0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
    ];
    let spin_arr = spin_wasm
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let spin_js = format!("const s = new Uint8Array([{spin_arr}]);");
    let mut next3 = 0;
    let spin_res = extract_from_module("spin.js", &spin_js, true, &mut next3);
    assert_eq!(spin_res.len(), 1);
    assert!(spin_res[0].decrypted_strings.is_empty());
}
