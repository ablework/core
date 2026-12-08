//! Shared Oxc-backed JavaScript/TypeScript front end (`syntax`) and
//! deterministic technology/obfuscator fingerprinting (`signal`).

pub mod signal;
pub mod syntax;

pub use syntax::{
    Analyzed, LineCol, LineIndex, Span, SyntaxDiagnostic, SyntaxUnit, analyze_file, ast, ast_util,
    bindings, line_index, source_type_for_path, taint, text_span,
};
