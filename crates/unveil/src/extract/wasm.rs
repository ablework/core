//! Spec-complete embedded WebAssembly (`.wasm`) detector, parser (`wasmparser`),
//! WAT disassembler (`wasmprinter`), toolchain/VM fingerprinter, and opt-in
//! zero-import `wasmi` linear-memory decryptor evaluator.
//!
//! Default tier is 100% static: parses sections, element tables, indirect
//! calls (`call_indirect`), Shannon entropy, compiler/toolchain signatures,
//! pseudo-decompiled summaries for small exported functions, and Base64 / hex /
//! byte-array / `Uint8Array` / post-fold `WebAssembly.instantiate` arguments.
//!
//! Opt-in tier (`--features wasm-eval` + `Options::wasm_eval == true`): runs
//! zero-import exported init/decryptor functions inside a fuel-metered and
//! memory-capped `wasmi` sandbox and diffs linear memory to recover decrypted
//! strings.

use std::collections::BTreeSet;
use std::path::Path;

use oxc_ast::AstKind;
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use serde::Serialize;
use wasmparser::{
    CompositeInnerType, ElementItems, ExternalKind, KnownCustom, Operator, Parser, Payload, TypeRef,
};

use crate::eval::{Machine, Value};

const WASM_MAGIC: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];
const MAX_WASM_BYTES: usize = 4 * 1024 * 1024;
const MAX_WAT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct WasmExport {
    pub name: String,
    pub kind: String,
    pub index: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WasmArtifact {
    pub index: usize,
    pub source_module: String,
    pub encoding: String,
    pub bytes: usize,
    pub wat_path: String,
    pub entropy: f64,
    pub toolchain: Option<String>,
    pub indirect_dispatch: bool,
    pub indirect_call_count: usize,
    pub elem_table_entries: usize,
    pub imports: Vec<WasmImport>,
    pub exports: Vec<WasmExport>,
    pub data_strings: Vec<String>,
    pub pseudo_decompile: Vec<String>,
    pub decrypted_strings: Vec<String>,
    #[serde(skip)]
    pub wat: String,
}

impl WasmArtifact {
    /// Concise human-readable single-line summary for audit headers.
    #[must_use]
    pub fn summary_line(&self) -> String {
        let exports: Vec<String> = self
            .exports
            .iter()
            .map(|e| format!("{}({})", e.name, e.kind))
            .collect();
        let imports: Vec<String> = self
            .imports
            .iter()
            .map(|i| format!("{}.{}", i.module, i.name))
            .collect();
        let mut line = format!(
            "{} ({} bytes, {}, entropy={:.3}): imports=[{}] exports=[{}] strings={}",
            self.wat_path,
            self.bytes,
            self.encoding,
            self.entropy,
            imports.join(", "),
            exports.join(", "),
            self.data_strings.len()
        );
        if let Some(tc) = &self.toolchain {
            line.push_str(&format!(" toolchain={tc}"));
        }
        if self.indirect_dispatch {
            line.push_str(&format!(
                " indirect_vm=true(elem={},calls={})",
                self.elem_table_entries, self.indirect_call_count
            ));
        }
        if !self.decrypted_strings.is_empty() {
            line.push_str(&format!(" decrypted={}", self.decrypted_strings.len()));
        }
        line
    }
}

/// Scans `module_code` for embedded WASM payloads and parses each statically
/// (or runs zero-import linear-memory decryption if `wasm_eval` is enabled).
pub fn extract_from_module(
    module_path: &str,
    module_code: &str,
    wasm_eval: bool,
    next_index: &mut usize,
) -> Vec<WasmArtifact> {
    if !module_code.contains("AGFzbQE")
        && !module_code.contains("WebAssembly")
        && !module_code.contains("97, 115, 109")
        && !module_code.contains("97,115,109")
        && !module_code.contains("0061736d01000000")
        && !module_code.contains("0061736D01000000")
        && !module_code.contains("\\u0000asm")
        && !module_code.contains("\\x00asm")
        && !module_code.contains("\0asm")
    {
        return Vec::new();
    }

    let mut found: Vec<(String, Vec<u8>)> = Vec::new();
    let _ = prism::analyze_file(Path::new("wasm_scan.js"), module_code, |unit| {
        extract_in_unit(unit, module_code, &mut found);
    });

    let mut seen_hashes: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut artifacts = Vec::new();
    for (encoding, bytes) in found {
        if bytes.len() < 8 || bytes.len() > MAX_WASM_BYTES || bytes[..8] != WASM_MAGIC {
            continue;
        }
        if !seen_hashes.insert(bytes.clone()) {
            continue;
        }
        let Some(parsed) = parse_wasm_binary(&bytes) else {
            continue;
        };
        let decrypted_strings = if wasm_eval {
            evaluate_wasm_decryptors(&bytes)
        } else {
            Vec::new()
        };
        let index = *next_index;
        *next_index += 1;
        let wat_path = format!("wasm/module_{index}.wat");
        artifacts.push(WasmArtifact {
            index,
            source_module: module_path.to_owned(),
            encoding,
            bytes: bytes.len(),
            wat_path,
            entropy: parsed.entropy,
            toolchain: parsed.toolchain,
            indirect_dispatch: parsed.elem_table_entries > 0 && parsed.indirect_call_count > 0,
            indirect_call_count: parsed.indirect_call_count,
            elem_table_entries: parsed.elem_table_entries,
            imports: parsed.imports,
            exports: parsed.exports,
            data_strings: parsed.data_strings,
            pseudo_decompile: parsed.pseudo_decompile,
            decrypted_strings,
            wat: parsed.wat,
        });
    }
    artifacts
}

fn extract_wasm_bytes_from_value(machine: &Machine<'_>, val: Value) -> Option<Vec<u8>> {
    match val {
        Value::Bytes(id) => {
            let slice = machine.bytes_slice(id)?;
            (slice.len() >= 8 && slice.len() <= MAX_WASM_BYTES && slice.starts_with(&WASM_MAGIC))
                .then(|| slice.to_vec())
        }
        Value::Array(id) => {
            let slice = machine.array_slice(id)?;
            if slice.len() < 8 || slice.len() > MAX_WASM_BYTES {
                return None;
            }
            let mut out = Vec::with_capacity(slice.len());
            for &el in slice {
                let Value::Num(n) = el else {
                    return None;
                };
                if !n.is_finite() || n.fract() != 0.0 || !(0.0..=255.0).contains(&n) {
                    return None;
                }
                out.push(n as u8);
            }
            out.starts_with(&WASM_MAGIC).then_some(out)
        }
        _ => None,
    }
}

fn extract_in_unit<'a, 'ast>(
    unit: &'a prism::SyntaxUnit<'a, 'ast>,
    module_code: &str,
    found: &mut Vec<(String, Vec<u8>)>,
) {
    let mut scan = WasmScan { found };
    scan.visit_program(unit.program);

    if module_code.contains("WebAssembly") {
        let mut machine = Machine::with_allocator(unit.allocator);
        let _ = machine.run_prelude(unit.program);
        let (saved, env) = machine.push_bindings_scope(&[]);
        for node in unit.semantic.nodes() {
            let arg_expr = match node.kind() {
                AstKind::NewExpression(expr) if is_wasm_ctor_or_method(&expr.callee, "Module") => {
                    expr.arguments.first().and_then(|a| a.as_expression())
                }
                AstKind::CallExpression(call)
                    if is_wasm_ctor_or_method(&call.callee, "instantiate")
                        || is_wasm_ctor_or_method(&call.callee, "compile")
                        || is_wasm_ctor_or_method(&call.callee, "instantiateStreaming") =>
                {
                    call.arguments.first().and_then(|a| a.as_expression())
                }
                _ => None,
            };
            if let Some(expr) = arg_expr
                && let Ok(val) = machine.eval_in_scope(env, expr)
                && let Some(bytes) = extract_wasm_bytes_from_value(&machine, val)
            {
                found.push(("webassembly-instantiate".to_owned(), bytes));
            }
        }
        machine.pop_bindings_scope(saved);
    }
}

struct WasmScan<'b> {
    found: &'b mut Vec<(String, Vec<u8>)>,
}

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

impl<'a> Visit<'a> for WasmScan<'_> {
    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        let Some(s) = lit.value.as_str() else {
            return;
        };
        if s.len() >= 12
            && s.starts_with("AGFzbQE")
            && let Some(bytes) = crate::util::base64_decode_bytes(s)
            && bytes.starts_with(&WASM_MAGIC)
        {
            self.found.push(("base64".to_owned(), bytes));
            return;
        }
        if s.len() >= 16
            && s.len() <= MAX_WASM_BYTES * 2
            && (s.starts_with("0061736d01000000") || s.starts_with("0061736D01000000"))
            && let Some(bytes) = decode_hex_bytes(s)
            && bytes.starts_with(&WASM_MAGIC)
        {
            self.found.push(("hex".to_owned(), bytes));
            return;
        }
        if s.starts_with("\u{0}asm\u{1}\u{0}\u{0}\u{0}") {
            let bytes: Option<Vec<u8>> = s
                .chars()
                .map(|ch| u8::try_from(u32::from(ch)).ok())
                .collect();
            if let Some(bytes) = bytes
                && bytes.len() <= MAX_WASM_BYTES
                && bytes.starts_with(&WASM_MAGIC)
            {
                self.found.push(("latin1-string".to_owned(), bytes));
            }
        }
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = strip_parens(&expr.callee)
            && id.name.as_str() == "Uint8Array"
            && expr.arguments.len() == 1
            && let Some(Expression::ArrayExpression(arr)) = expr.arguments[0].as_expression()
            && let Some(bytes) = extract_byte_array(arr)
        {
            self.found.push(("uint8array".to_owned(), bytes));
            return;
        }
        walk::walk_new_expression(self, expr);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::StaticMemberExpression(m) = strip_parens(&call.callee)
            && let Expression::Identifier(obj) = strip_parens(&m.object)
            && obj.name.as_str() == "Uint8Array"
        {
            if m.property.name.as_str() == "from"
                && call.arguments.len() == 1
                && let Some(Expression::ArrayExpression(arr)) = call.arguments[0].as_expression()
                && let Some(bytes) = extract_byte_array(arr)
            {
                self.found.push(("uint8array".to_owned(), bytes));
                return;
            }
            if m.property.name.as_str() == "of"
                && call.arguments.len() >= 8
                && call.arguments.len() <= MAX_WASM_BYTES
                && let Some(bytes) = extract_byte_args(&call.arguments)
            {
                self.found.push(("uint8array".to_owned(), bytes));
                return;
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_array_expression(&mut self, arr: &ArrayExpression<'a>) {
        if let Some(bytes) = extract_byte_array(arr) {
            self.found.push(("byte-array".to_owned(), bytes));
            return;
        }
        walk::walk_array_expression(self, arr);
    }
}

fn is_wasm_ctor_or_method(expr: &Expression<'_>, method: &str) -> bool {
    matches!(
        strip_parens(expr),
        Expression::StaticMemberExpression(m)
            if m.property.name.as_str() == method
            && matches!(strip_parens(&m.object), Expression::Identifier(id) if id.name.as_str() == "WebAssembly")
    )
}

fn extract_byte_array(arr: &ArrayExpression<'_>) -> Option<Vec<u8>> {
    if arr.elements.len() < 8 || arr.elements.len() > MAX_WASM_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(arr.elements.len());
    for el in &arr.elements {
        let Some(Expression::NumericLiteral(n)) = el.as_expression() else {
            return None;
        };
        if !n.value.is_finite() || n.value < 0.0 || n.value > 255.0 || n.value.fract() != 0.0 {
            return None;
        }
        bytes.push(n.value as u8);
    }
    bytes.starts_with(&WASM_MAGIC).then_some(bytes)
}

fn extract_byte_args(args: &[Argument<'_>]) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(args.len());
    for arg in args {
        let Some(Expression::NumericLiteral(n)) = arg.as_expression() else {
            return None;
        };
        if !n.value.is_finite() || n.value < 0.0 || n.value > 255.0 || n.value.fract() != 0.0 {
            return None;
        }
        bytes.push(n.value as u8);
    }
    bytes.starts_with(&WASM_MAGIC).then_some(bytes)
}

fn decode_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let (chunks, rem) = s.as_bytes().as_chunks::<2>();
    if !rem.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Spec-complete `wasmparser` + `wasmprinter` analysis & pseudo-decompiler
// ---------------------------------------------------------------------------

struct ParsedWasm {
    entropy: f64,
    toolchain: Option<String>,
    indirect_call_count: usize,
    elem_table_entries: usize,
    imports: Vec<WasmImport>,
    exports: Vec<WasmExport>,
    data_strings: Vec<String>,
    pseudo_decompile: Vec<String>,
    wat: String,
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    (h * 1000.0).round() / 1000.0
}

fn external_kind_name(kind: ExternalKind) -> &'static str {
    match kind {
        ExternalKind::Func | ExternalKind::FuncExact => "func",
        ExternalKind::Table => "table",
        ExternalKind::Memory => "memory",
        ExternalKind::Global => "global",
        ExternalKind::Tag => "tag",
    }
}

fn type_ref_kind_name(ty: TypeRef) -> &'static str {
    match ty {
        TypeRef::Func(_) | TypeRef::FuncExact(_) => "func",
        TypeRef::Table(_) => "table",
        TypeRef::Memory(_) => "memory",
        TypeRef::Global(_) => "global",
        TypeRef::Tag(_) => "tag",
    }
}

fn detect_toolchain_str(s: &str) -> Option<&'static str> {
    let lower = s.to_ascii_lowercase();
    if lower.contains("rustc") || lower.contains("wasm-bindgen") || lower.contains("__wbindgen") {
        Some("rust")
    } else if lower.contains("emscripten") || lower.contains("__wasm_call_ctors") {
        Some("emscripten")
    } else if lower.contains("tinygo") {
        Some("tinygo")
    } else if lower.contains("assemblyscript") {
        Some("assemblyscript")
    } else if lower.contains("gojs") || lower.contains("syscall/js") {
        Some("go")
    } else if lower.contains("clang") || lower.contains("llvm") {
        Some("clang")
    } else {
        None
    }
}

fn parse_wasm_binary(bytes: &[u8]) -> Option<ParsedWasm> {
    let mut types: Vec<(usize, usize)> = Vec::new();
    let mut imports: Vec<WasmImport> = Vec::new();
    let mut imported_func_count = 0u32;
    let mut func_types: Vec<u32> = Vec::new();
    let mut exports: Vec<WasmExport> = Vec::new();
    let mut data_strings: Vec<String> = Vec::new();
    let mut elem_table_entries = 0usize;
    let mut indirect_call_count = 0usize;
    let mut toolchain: Option<String> = None;
    let mut code_bodies: Vec<(u32, Vec<String>)> = Vec::new();
    let mut cur_local_func_idx = 0u32;

    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.ok()?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rg = rec_group.ok()?;
                    for sub in rg.into_types() {
                        if let CompositeInnerType::Func(ft) = sub.composite_type.inner {
                            types.push((ft.params().len(), ft.results().len()));
                        } else {
                            types.push((0, 0));
                        }
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports() {
                    let imp = imp.ok()?;
                    if toolchain.is_none()
                        && let Some(tc) = detect_toolchain_str(imp.module)
                            .or_else(|| detect_toolchain_str(imp.name))
                    {
                        toolchain = Some(tc.to_owned());
                    }
                    if matches!(imp.ty, TypeRef::Func(_) | TypeRef::FuncExact(_)) {
                        imported_func_count += 1;
                    }
                    imports.push(WasmImport {
                        module: imp.module.to_owned(),
                        name: imp.name.to_owned(),
                        kind: type_ref_kind_name(imp.ty).to_owned(),
                    });
                }
            }
            Payload::FunctionSection(reader) => {
                for type_idx in reader {
                    func_types.push(type_idx.ok()?);
                }
            }
            Payload::ExportSection(reader) => {
                for exp in reader {
                    let exp = exp.ok()?;
                    if toolchain.is_none()
                        && let Some(tc) = detect_toolchain_str(exp.name)
                    {
                        toolchain = Some(tc.to_owned());
                    }
                    exports.push(WasmExport {
                        name: exp.name.to_owned(),
                        kind: external_kind_name(exp.kind).to_owned(),
                        index: exp.index,
                    });
                }
            }
            Payload::ElementSection(reader) => {
                for elem in reader {
                    let elem = elem.ok()?;
                    match elem.items {
                        ElementItems::Functions(funcs) => {
                            elem_table_entries += funcs.count() as usize;
                        }
                        ElementItems::Expressions(_, exprs) => {
                            elem_table_entries += exprs.count() as usize;
                        }
                    }
                }
            }
            Payload::DataSection(reader) => {
                for seg in reader {
                    let seg = seg.ok()?;
                    extract_printable_strings(seg.data, &mut data_strings);
                }
            }
            Payload::CustomSection(custom) => {
                if let KnownCustom::Producers(prod) = custom.as_known() {
                    for field in prod.into_iter().flatten() {
                        for val in field.values.into_iter().flatten() {
                            if toolchain.is_none()
                                && let Some(tc) = detect_toolchain_str(val.name)
                            {
                                toolchain = Some(tc.to_owned());
                            }
                        }
                    }
                } else if toolchain.is_none()
                    && let Some(tc) = detect_toolchain_str(custom.name())
                {
                    toolchain = Some(tc.to_owned());
                }
            }
            Payload::CodeSectionEntry(body) => {
                let func_idx = imported_func_count + cur_local_func_idx;
                let type_idx = func_types
                    .get(cur_local_func_idx as usize)
                    .copied()
                    .unwrap_or(0);
                let (params, results) = types.get(type_idx as usize).copied().unwrap_or((0, 0));
                cur_local_func_idx += 1;

                let mut ops = Vec::new();
                if let Ok(reader) = body.get_operators_reader() {
                    for op in reader {
                        let Ok(op) = op else {
                            break;
                        };
                        if matches!(
                            op,
                            Operator::CallIndirect { .. } | Operator::ReturnCallIndirect { .. }
                        ) {
                            indirect_call_count += 1;
                        }
                        if ops.len() < 48 {
                            ops.push(op);
                        }
                    }
                }
                if ops.len() <= 32
                    && let Some(lines) = pseudo_decompile_ops(&ops, params, results)
                {
                    code_bodies.push((func_idx, lines));
                }
            }
            _ => {}
        }
    }

    if toolchain.is_none() {
        for s in &data_strings {
            if let Some(tc) = detect_toolchain_str(s) {
                toolchain = Some(tc.to_owned());
                break;
            }
        }
    }

    let exported_func_names: std::collections::BTreeMap<u32, String> = exports
        .iter()
        .filter(|e| e.kind == "func")
        .map(|e| (e.index, e.name.clone()))
        .collect();
    let mut pseudo_decompile = Vec::new();
    for (func_idx, lines) in code_bodies {
        if lines.is_empty() {
            continue;
        }
        let label = exported_func_names
            .get(&func_idx)
            .cloned()
            .unwrap_or_else(|| format!("func_{func_idx}"));
        pseudo_decompile.push(format!("{label}: {}", lines.join("; ")));
        if pseudo_decompile.len() >= 32 {
            break;
        }
    }

    let mut wat = wasmprinter::print_bytes(bytes).ok()?;
    if wat.len() > MAX_WAT_BYTES {
        let bound = wat.floor_char_boundary(MAX_WAT_BYTES);
        wat.truncate(bound);
        wat.push_str("\n;; [truncated]\n");
    }

    Some(ParsedWasm {
        entropy: shannon_entropy(bytes),
        toolchain,
        indirect_call_count,
        elem_table_entries,
        imports,
        exports,
        data_strings,
        pseudo_decompile,
        wat,
    })
}

fn pseudo_decompile_ops(
    ops: &[Operator<'_>],
    params: usize,
    results: usize,
) -> Option<Vec<String>> {
    let mut stack: Vec<String> = Vec::new();
    let mut stmts: Vec<String> = Vec::new();
    let mut locals: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();
    for p in 0..params {
        locals.insert(p as u32, format!("arg{p}"));
    }

    for op in ops {
        match op {
            Operator::LocalGet { local_index } => {
                let name = locals
                    .get(local_index)
                    .cloned()
                    .unwrap_or_else(|| format!("loc{local_index}"));
                stack.push(name);
            }
            Operator::LocalSet { local_index } => {
                let val = stack.pop()?;
                let name = locals
                    .get(local_index)
                    .cloned()
                    .unwrap_or_else(|| format!("loc{local_index}"));
                stmts.push(format!("{name} = {val}"));
            }
            Operator::LocalTee { local_index } => {
                let val = stack.last()?.clone();
                let name = locals
                    .get(local_index)
                    .cloned()
                    .unwrap_or_else(|| format!("loc{local_index}"));
                stmts.push(format!("{name} = {val}"));
            }
            Operator::I32Const { value } => stack.push(value.to_string()),
            Operator::I64Const { value } => stack.push(format!("{value}i64")),
            Operator::I32Add => bin_pseudo(&mut stack, "+")?,
            Operator::I32Sub => bin_pseudo(&mut stack, "-")?,
            Operator::I32Mul => bin_pseudo(&mut stack, "*")?,
            Operator::I32Xor => bin_pseudo(&mut stack, "^")?,
            Operator::I32And => bin_pseudo(&mut stack, "&")?,
            Operator::I32Or => bin_pseudo(&mut stack, "|")?,
            Operator::I32Shl => bin_pseudo(&mut stack, "<<")?,
            Operator::I32ShrS => bin_pseudo(&mut stack, ">>")?,
            Operator::I32ShrU => bin_pseudo(&mut stack, ">>>")?,
            Operator::I32Eq => bin_pseudo(&mut stack, "==")?,
            Operator::I32Ne => bin_pseudo(&mut stack, "!=")?,
            Operator::I32LtS | Operator::I32LtU => bin_pseudo(&mut stack, "<")?,
            Operator::I32GtS | Operator::I32GtU => bin_pseudo(&mut stack, ">")?,
            Operator::I32Eqz => {
                let a = stack.pop()?;
                stack.push(format!("({a} == 0)"));
            }
            Operator::I32Load { memarg } => {
                let addr = stack.pop()?;
                stack.push(format!("mem32[{addr} + {}]", memarg.offset));
            }
            Operator::I32Load8U { memarg } => {
                let addr = stack.pop()?;
                stack.push(format!("mem8[{addr} + {}]", memarg.offset));
            }
            Operator::I32Store { memarg } => {
                let (val, addr) = (stack.pop()?, stack.pop()?);
                stmts.push(format!("mem32[{addr} + {}] = {val}", memarg.offset));
            }
            Operator::I32Store8 { memarg } => {
                let (val, addr) = (stack.pop()?, stack.pop()?);
                stmts.push(format!("mem8[{addr} + {}] = {val}", memarg.offset));
            }
            Operator::CallIndirect { type_index, .. } => {
                let idx = stack.pop()?;
                stmts.push(format!("call_indirect<type {type_index}>({idx})"));
            }
            Operator::End => break,
            Operator::Return => {
                if results > 0
                    && let Some(v) = stack.pop()
                {
                    stmts.push(format!("return {v}"));
                } else {
                    stmts.push("return".to_owned());
                }
                return Some(stmts);
            }
            _ => return None,
        }
    }

    if results > 0
        && let Some(v) = stack.pop()
    {
        stmts.push(format!("return {v}"));
    }
    Some(stmts)
}

fn bin_pseudo(stack: &mut Vec<String>, sym: &str) -> Option<()> {
    let (Some(b), Some(a)) = (stack.pop(), stack.pop()) else {
        return None;
    };
    stack.push(format!("({a} {sym} {b})"));
    Some(())
}

fn extract_printable_strings(bytes: &[u8], out: &mut Vec<String>) {
    let mut cur = String::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            cur.push(char::from(b));
        } else {
            if cur.len() >= 4 && out.len() < 128 {
                out.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 4 && out.len() < 128 {
        out.push(cur);
    }
}

// ---------------------------------------------------------------------------
// Opt-in pure-Rust `wasmi` zero-import linear-memory decryptor evaluator
// ---------------------------------------------------------------------------

#[cfg(feature = "wasm-eval")]
fn evaluate_wasm_decryptors(bytes: &[u8]) -> Vec<String> {
    use wasmi::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};

    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg);
    let Ok(module) = Module::new(&engine, bytes) else {
        return Vec::new();
    };
    // Refuse any WASM module requiring host/WASI imports.
    if module.imports().next().is_some() {
        return Vec::new();
    }

    let limits = StoreLimitsBuilder::new()
        .memory_size(16 * 1024 * 1024)
        .tables(8)
        .table_elements(4096)
        .instances(1)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|lim| lim);
    if store.set_fuel(1_000_000).is_err() {
        return Vec::new();
    }

    let linker = Linker::<wasmi::StoreLimits>::new(&engine);
    let Ok(instance) = linker.instantiate_and_start(&mut store, &module) else {
        return Vec::new();
    };

    let memories: Vec<wasmi::Memory> = instance
        .exports(&store)
        .filter_map(|e| e.into_memory())
        .collect();
    if memories.is_empty() {
        return Vec::new();
    }

    let mut before_strings: BTreeSet<String> = BTreeSet::new();
    for mem in &memories {
        let mut s = Vec::new();
        extract_printable_strings(mem.data(&store), &mut s);
        before_strings.extend(s);
    }

    let func_export_names: Vec<String> = instance
        .exports(&store)
        .filter_map(|e| {
            let name = e.name().to_owned();
            e.into_func().map(|_| name)
        })
        .collect();

    let mut recovered: BTreeSet<String> = BTreeSet::new();

    // 1) Execute zero-arg init/decrypt exports `() -> ()` and `() -> i32`.
    for name in &func_export_names {
        if let Ok(func) = instance.get_typed_func::<(), ()>(&store, name) {
            let _ = store.set_fuel(1_000_000);
            let _ = func.call(&mut store, ());
        } else if let Ok(func) = instance.get_typed_func::<(), i32>(&store, name) {
            let _ = store.set_fuel(250_000);
            if let Ok(ptr) = func.call(&mut store, ())
                && let Some(s) = read_cstr_from_memories(&memories, &store, ptr)
                && !before_strings.contains(&s)
            {
                recovered.insert(s);
            }
        }
    }

    // 2) Probe string-lookup exports `(i32) -> i32` across small table indices `0..32`.
    for name in &func_export_names {
        let lower = name.to_ascii_lowercase();
        if !(lower.contains("str")
            || lower.contains("dec")
            || lower.contains("get")
            || lower.contains("msg")
            || lower.contains("key")
            || lower.contains("txt")
            || lower.contains("crypt")
            || lower.contains("lookup"))
        {
            continue;
        }
        let Ok(func) = instance.get_typed_func::<i32, i32>(&store, name) else {
            continue;
        };
        for id in 0..32i32 {
            let _ = store.set_fuel(250_000);
            let Ok(ptr) = func.call(&mut store, id) else {
                break;
            };
            if let Some(s) = read_cstr_from_memories(&memories, &store, ptr)
                && !before_strings.contains(&s)
            {
                recovered.insert(s);
            }
        }
    }

    // 3) Diff all linear memories for newly materialized printable strings.
    for mem in &memories {
        let mut after = Vec::new();
        extract_printable_strings(mem.data(&store), &mut after);
        for s in after {
            if !before_strings.contains(&s) {
                recovered.insert(s);
            }
        }
    }

    recovered.into_iter().take(256).collect()
}

#[cfg(feature = "wasm-eval")]
fn read_cstr_from_memories<T>(
    memories: &[wasmi::Memory],
    store: &wasmi::Store<T>,
    ptr: i32,
) -> Option<String> {
    let offset = usize::try_from(ptr).ok()?;
    for mem in memories {
        let data = mem.data(store);
        if offset >= data.len() {
            continue;
        }
        let slice = &data[offset..];
        let end = slice
            .iter()
            .take(1024)
            .position(|&b| b == 0)
            .unwrap_or_else(|| slice.len().min(1024));
        let raw = &slice[..end];
        if raw.len() >= 4
            && raw.iter().all(|&b| (0x20..=0x7e).contains(&b))
            && let Ok(s) = std::str::from_utf8(raw)
        {
            return Some(s.to_owned());
        }
    }
    None
}

#[cfg(not(feature = "wasm-eval"))]
fn evaluate_wasm_decryptors(_bytes: &[u8]) -> Vec<String> {
    Vec::new()
}
