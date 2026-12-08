//! Oxc front end.
//!
//! The rest of the engine sees a [`SyntaxUnit`] with parser-agnostic facts: source text,
//! a line index, module bindings, and taint facts. AST references are scoped to the
//! closure passed to [`analyze_file`] so arena lifetimes never escape into the engine.

pub mod ast_util;
pub mod bindings;
pub mod line_index;
pub mod taint;

use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::{Comment, Program};
use oxc_parser::Parser;
use oxc_semantic::{Semantic, SemanticBuilder};
use oxc_span::{GetSpan, SourceType};
use schema::finding::TextSpan;

pub use line_index::{LineCol, LineIndex};
pub use oxc_ast::ast;
pub use oxc_span::Span;

/// A syntax problem that does not stop the scan of other files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxDiagnostic {
    pub message: String,
    pub span: Option<TextSpan>,
}

/// Parsed, indexed file available to rules for the duration of a closure.
pub struct SyntaxUnit<'a, 'ast> {
    pub path: &'a Path,
    pub source: &'a str,
    pub source_type: SourceType,
    pub program: &'a Program<'ast>,
    pub semantic: &'a Semantic<'ast>,
    /// The arena that owns the AST. Passes that parse generated sources into
    /// the module's lifetime (dynamic `Function`/`eval`) allocate here instead
    /// of leaking a fresh allocator per source.
    pub allocator: &'a Allocator,
    pub comments: &'a [Comment],
    pub line_index: &'a LineIndex,
    /// `true` when the parser could not recover and the AST is empty.
    pub fatal_error: bool,
}

impl SyntaxUnit<'_, '_> {
    /// Returns the source text for a 1-based line, without its line ending.
    #[must_use]
    pub fn line_text(&self, line: u32) -> Option<&str> {
        self.line_index.line_text(self.source, line)
    }

    #[must_use]
    pub fn span_text(&self, span: TextSpan) -> &str {
        let start = self.source.floor_char_boundary(span.start as usize);
        let end = self.source.ceil_char_boundary(span.end as usize);
        &self.source[start..end]
    }
}

/// Result of parsing and analyzing one file.
pub struct Analyzed<T> {
    pub value: T,
    pub diagnostics: Vec<SyntaxDiagnostic>,
    pub fatal_error: bool,
}

/// Parses `source` and invokes `f` while the Oxc arena and semantic model are alive.
///
/// Parse errors are returned alongside the value. Recoverable errors still produce an
/// AST, so rules run when the parser could build a tree.
pub fn analyze_file<T>(
    path: &Path,
    source: &str,
    f: impl for<'a, 'ast> FnOnce(&SyntaxUnit<'a, 'ast>) -> T,
) -> Analyzed<T> {
    let source_type = source_type_for_path(path);
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, source_type).parse();

    let mut diagnostics = Vec::new();
    for diagnostic in &parsed.diagnostics {
        let span = diagnostic.labels.first().map(|label| {
            let span = label.span();
            TextSpan::new(span.start, span.end)
        });
        diagnostics.push(SyntaxDiagnostic {
            message: diagnostic.message.to_string(),
            span,
        });
    }

    let fatal_error = parsed.fatal_error;
    let program = parsed.program;
    let semantic_result = SemanticBuilder::new_linter().build(&program);
    for diagnostic in &semantic_result.diagnostics {
        let span = diagnostic.labels.first().map(|label| {
            let span = label.span();
            TextSpan::new(span.start, span.end)
        });
        diagnostics.push(SyntaxDiagnostic {
            message: diagnostic.message.to_string(),
            span,
        });
    }
    let semantic = semantic_result.semantic;

    let line_index = LineIndex::new(source);
    let comments: &[Comment] = program.comments.as_slice();
    let unit = SyntaxUnit {
        path,
        source,
        source_type,
        program: &program,
        semantic: &semantic,
        allocator: &allocator,
        comments,
        line_index: &line_index,
        fatal_error,
    };
    let value = f(&unit);

    Analyzed {
        value,
        diagnostics,
        fatal_error,
    }
}

/// Chooses an Oxc source type. JavaScript files get JSX enabled because React projects
/// routinely use JSX in `.js`/`.jsx` files; TypeScript `.ts` files keep angle-bracket
/// assertions available.
#[must_use]
pub fn source_type_for_path(path: &Path) -> SourceType {
    let extension = path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut source_type =
        SourceType::from_path(path).unwrap_or_else(|_| SourceType::mjs().with_jsx(true));
    if matches!(extension.as_str(), "js" | "mjs" | "cjs" | "jsx") {
        source_type = source_type.with_jsx(true);
    }
    source_type
}

/// Returns the span of an Oxc node as a parser-independent [`TextSpan`].
#[must_use]
pub fn text_span(node: &impl GetSpan) -> TextSpan {
    let span = node.span();
    TextSpan::new(span.start, span.end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tsx_with_semantic_model() {
        let source = "const el = <div>{value}</div>;";
        let analyzed = analyze_file(Path::new("component.tsx"), source, |unit| {
            assert_eq!(unit.program.body.len(), 1);
            assert!(!unit.semantic.nodes().is_empty());
            unit.line_index.line_count()
        });
        assert_eq!(analyzed.value, 1);
        assert!(
            analyzed.diagnostics.is_empty(),
            "{:?}",
            analyzed.diagnostics
        );
    }

    #[test]
    fn parses_jsx_in_jo_js_files() {
        let analyzed = analyze_file(
            Path::new("component.js"),
            "export default () => <div />;",
            |_| (),
        );
        assert!(
            analyzed.diagnostics.is_empty(),
            "{:?}",
            analyzed.diagnostics
        );
    }
}
