//! Deterministic scale coverage for the bundle deobfuscator.
//!
//! The bundle is generated in memory: no fixture file is read and no output is
//! written. Each factory carries a small string array, folded constants, and a
//! `require` of the next module, which is the shape a real webpack bundle takes
//! once the loader is stripped away.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use unveil::{Format, Options, Report};

/// Module factories in the generated table, plus the entry factory.
const MODULES: usize = 2_100;
/// Lower bound the generated input has to meet.
const MIN_INPUT_LINES: usize = 50_000;

fn generated_bundle() -> String {
    let mut source = String::with_capacity(2_000_000);
    source.push_str("(function () {\n");
    source.push_str("    var table = {\n");
    source.push_str("        \"./src/index.js\": function (module, exports, require) {\n");
    source.push_str(
        "            var _0xstr = [\"hello-\" + \"entry\", \"alpha-\" + \"entry\", \
         \"beta-\" + \"entry\", \"gamma-\" + \"entry\"];\n",
    );
    source.push_str("            var _0xlabel = _0xstr[0];\n");
    source.push_str("            var first = require(\"./src/m0000.js\");\n");
    source.push_str("            module.exports = { label: _0xlabel, first: first };\n");
    source.push_str("        },\n");
    for index in 0..MODULES {
        push_factory(&mut source, index);
    }
    source.push_str("    };\n");
    source.push_str("    function load(id) {\n");
    source.push_str("        return table[id];\n");
    source.push_str("    }\n");
    source.push_str("    load(\"./src/index.js\");\n");
    source.push_str("})();\n");
    source
}

/// One 24-line entry in the module table.
///
/// The string array is concatenated first and read through numeric indices, so
/// folding needs two rounds: literal concatenation, then array access.
fn push_factory(source: &mut String, index: usize) {
    let id = format!("./src/m{index:04}.js");
    let next = format!("./src/m{:04}.js", (index + 1) % MODULES);
    source.push_str(&format!(
        "        \"{id}\": function (module, exports, require) {{\n"
    ));
    source.push_str(&format!(
        "            var _0xstr = [\"hello-\" + \"{index}\", \"alpha-\" + \"{index}\", \
         \"beta-\" + \"{index}\", \"gamma-\" + \"{index}\"];\n"
    ));
    source.push_str("            var _0xlabel = _0xstr[0];\n");
    source.push_str("            var _0xstatus = _0xstr[1];\n");
    source.push_str(&format!("            var _0xnext = require(\"{next}\");\n"));
    source.push_str("            var _0xcode = 1 + 2;\n");
    source.push_str(&format!(
        "            var _0xdata = {{ kind: \"module\", index: {index} }};\n"
    ));
    source.push_str("            function helper(value) {\n");
    source.push_str("                return _0xlabel + \":\" + value;\n");
    source.push_str("            }\n");
    source.push_str("            function describe() {\n");
    source.push_str("                return _0xlabel + \"/\" + _0xstatus;\n");
    source.push_str("            }\n");
    source.push_str("            module.exports = {\n");
    source.push_str(&format!("                id: {index},\n"));
    source.push_str("                label: _0xlabel,\n");
    source.push_str("                status: _0xstatus,\n");
    source.push_str("                next: _0xnext,\n");
    source.push_str("                code: _0xcode,\n");
    source.push_str("                data: _0xdata,\n");
    source.push_str("                helper: helper,\n");
    source.push_str("                describe: describe\n");
    source.push_str("            };\n");
    source.push_str("        },\n");
}

#[test]
fn handles_a_generated_fifty_thousand_line_bundle() {
    let source = generated_bundle();
    let lines = source.lines().count();
    assert!(
        lines >= MIN_INPUT_LINES,
        "generated bundle is only {lines} lines, expected at least {MIN_INPUT_LINES}"
    );

    let temp = std::env::temp_dir();
    let input = temp.join("deobfuscate-scale-bundle.js");
    let options = Options::default();

    let first_start = Instant::now();
    let first = Report::run(&input, &source, &options);
    let first_elapsed = first_start.elapsed();

    let second_start = Instant::now();
    let second = Report::run(&input, &source, &options);
    let second_elapsed = second_start.elapsed();

    let manifest = serde_json::to_string(&first.manifest).expect("serialize manifest");
    let again = serde_json::to_string(&second.manifest).expect("serialize manifest");
    eprintln!(
        "scale: {lines} input lines ({} bytes), {} modules, first run {first_elapsed:?}, \
         second run {second_elapsed:?}, manifest {} bytes, bytes_in {}, bytes_out {}",
        source.len(),
        first.manifest.totals.modules,
        manifest.len(),
        first.manifest.totals.bytes_in,
        first.manifest.totals.bytes_out,
    );

    assert_eq!(manifest, again, "two runs must serialize byte-identically");
    assert_eq!(first.manifest.schema, 2);
    assert_eq!(first.manifest.format, Format::Bundle);
    assert_eq!(first.manifest.modules.len(), MODULES + 1);
    assert_eq!(first.manifest.totals.modules, MODULES + 1);
    assert_eq!(first.manifest.entry.as_deref(), Some("src/index.js"));
    assert_eq!(first.manifest.input, "deobfuscate-scale-bundle.js");

    let temp_text = temp.to_string_lossy();
    let input_text = input.to_string_lossy();
    assert!(
        !manifest.contains(temp_text.as_ref()),
        "manifest leaked the temp dir"
    );
    assert!(
        !manifest.contains(input_text.as_ref()),
        "manifest leaked the input path"
    );
    for file in &first.files {
        assert!(
            !Path::new(&file.path).is_absolute(),
            "output path is absolute: {}",
            file.path
        );
        assert!(
            !file.path.contains(temp_text.as_ref()),
            "output path leaked the temp dir: {}",
            file.path
        );
        assert!(
            !file.contents.contains(temp_text.as_ref()),
            "output contents leaked the temp dir: {}",
            file.path
        );
    }

    let files: BTreeMap<&str, &str> = first
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.contents.as_str()))
        .collect();
    assert_eq!(
        files.len(),
        first.files.len(),
        "output paths must be unique"
    );
    assert_eq!(
        files.len(),
        first.manifest.modules.len() + 1,
        "modules plus index.js"
    );
    assert!(files.contains_key("index.js"));
    let entry = first.manifest.entry.as_deref().expect("entry path");
    assert!(files.contains_key(entry), "entry path {entry} has no file");

    for module in &first.manifest.modules {
        assert!(
            !Path::new(&module.path).is_absolute(),
            "module path is absolute: {}",
            module.path
        );
        let contents = files.get(module.path.as_str()).copied().unwrap_or_else(|| {
            panic!(
                "missing output file for module {} ({})",
                module.id, module.path
            )
        });
        assert!(
            !contents.is_empty(),
            "empty output for module {}",
            module.path
        );
    }

    // Module 42 is representative: its string array concatenations fold first,
    // then the numeric array reads fold to plain string literals.
    let target = first
        .manifest
        .modules
        .iter()
        .find(|module| module.id == "./src/m0042.js")
        .expect("module ./src/m0042.js");
    let body = files
        .get(target.path.as_str())
        .copied()
        .expect("module body");
    assert!(
        body.contains("\"hello-42\""),
        "folded label missing:\n{body}"
    );
    assert!(
        body.contains("\"alpha-42\""),
        "folded status missing:\n{body}"
    );
    assert!(
        !body.contains("_0xstr[0]"),
        "string-array read survived:\n{body}"
    );
    assert!(
        !body.contains("_0xstr[1]"),
        "string-array read survived:\n{body}"
    );
    assert!(
        target.stats.strings > 0,
        "no string folds recorded for {}",
        target.path
    );
    assert!(
        first.manifest.totals.strings > 0,
        "no string folds recorded in totals"
    );
}
