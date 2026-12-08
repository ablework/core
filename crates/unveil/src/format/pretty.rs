//! Stable `oxc_codegen` reprinting with bidirectional offset anchor maps.

use std::path::Path;

use oxc_span::Span;

/// Generated-to-source anchors from the printer's source map.
///
/// Reprinting changes whitespace and quote style, so offsets cannot be reused.
/// The printer emits a token anchor for every syntactic element; mapping a span
/// to the first anchor at or after each endpoint recovers the source range.
#[derive(Debug, Clone, Default)]
pub(crate) struct PrettyMap {
    /// `(generated offset, source offset)`, sorted by generated offset.
    anchors: Vec<(u32, u32)>,
    /// `(source offset, generated offset)`, sorted by source offset.
    by_source: Vec<(u32, u32)>,
    source_len: u32,
    generated_len: u32,
}

impl PrettyMap {
    pub(crate) fn inverse_span(&self, span: Span) -> Span {
        let start = self.source_at(span.start);
        let end = self.source_at(span.end).max(start);
        Span::new(start, end)
    }

    fn source_at(&self, generated: u32) -> u32 {
        let index = self
            .anchors
            .partition_point(|(offset, _)| *offset < generated);
        self.anchors
            .get(index)
            .map_or(self.source_len, |(_, source)| *source)
    }

    /// Maps a span in the pre-reprint source to the reprinted text.
    pub(crate) fn forward_span(&self, span: Span) -> Span {
        let start = self.generated_at(span.start);
        let end = self.generated_at(span.end).max(start);
        Span::new(start, end)
    }

    fn generated_at(&self, source: u32) -> u32 {
        let index = self
            .by_source
            .partition_point(|(offset, _)| *offset < source);
        self.by_source
            .get(index)
            .map_or(self.generated_len, |(_, generated)| *generated)
    }
}

/// Reprints a parsed `Program` with four-space indentation and optional anchor map.
pub(crate) fn codegen_with_map(
    source: &str,
    program: &oxc_ast::ast::Program<'_>,
    need_map: bool,
) -> (String, Option<PrettyMap>) {
    let source_map_path = need_map.then(|| Path::new("module.js").to_path_buf());
    let printed = oxc_codegen::Codegen::new()
        .with_options(oxc_codegen::CodegenOptions {
            indent_char: oxc_codegen::IndentChar::Space,
            indent_width: 4,
            source_map_path,
            ..Default::default()
        })
        .build(program);
    let Some(map) = printed.map else {
        return (printed.code, None);
    };
    let mut src_lines = LineTable::new(source);
    let mut dst_lines = LineTable::new(&printed.code);
    let mut anchors = Vec::new();
    for token in map.get_tokens() {
        let generated = dst_lines.offset_at(token.get_dst_line(), token.get_dst_col());
        let original = src_lines.offset_at(token.get_src_line(), token.get_src_col());
        anchors.push((generated, original));
    }
    anchors.sort_unstable();
    anchors.dedup_by_key(|(generated, _)| *generated);
    if anchors.is_empty() {
        return (printed.code, None);
    }
    let mut by_source = anchors.clone();
    by_source.sort_unstable_by_key(|(_, source)| *source);
    by_source.dedup_by_key(|(_, source)| *source);
    let source_len = u32::try_from(source.len()).unwrap_or(u32::MAX);
    let generated_len = u32::try_from(printed.code.len()).unwrap_or(u32::MAX);
    (
        printed.code,
        Some(PrettyMap {
            anchors,
            by_source,
            source_len,
            generated_len,
        }),
    )
}

/// Reprints a parsed module with stable four-space indentation.
///
/// Returns `None` when the input does not parse; a broken module is still worth
/// splitting and reporting, so callers fall back to the original text.
pub(crate) fn pretty(source: &str, need_map: bool) -> Option<(String, Option<PrettyMap>)> {
    let analyzed = prism::analyze_file(Path::new("module.js"), source, |unit| {
        codegen_with_map(source, unit.program, need_map)
    });
    if analyzed.fatal_error {
        None
    } else {
        Some(analyzed.value)
    }
}

/// $O(1)$ per-token line + UTF-16 column to byte-offset table.
struct LineTable<'a> {
    source: &'a str,
    starts: Vec<usize>,
    is_ascii: Vec<bool>,
    utf16_tables: Vec<Option<Vec<u32>>>,
}

impl<'a> LineTable<'a> {
    fn new(source: &'a str) -> Self {
        let mut starts = vec![0usize];
        let mut is_ascii = Vec::new();
        let mut line_ascii = true;
        for (index, &byte) in source.as_bytes().iter().enumerate() {
            if byte >= 0x80 {
                line_ascii = false;
            }
            if byte == b'\n' {
                is_ascii.push(line_ascii);
                starts.push(index + 1);
                line_ascii = true;
            }
        }
        is_ascii.push(line_ascii);
        let utf16_tables = vec![None; starts.len()];
        Self {
            source,
            starts,
            is_ascii,
            utf16_tables,
        }
    }

    fn offset_at(&mut self, line: u32, column: u32) -> u32 {
        let line = line as usize;
        if line >= self.starts.len() {
            return u32::try_from(self.source.len()).unwrap_or(u32::MAX);
        }
        let start = self.starts[line];
        let end = self
            .starts
            .get(line + 1)
            .copied()
            .unwrap_or(self.source.len());
        if self.is_ascii[line] {
            let clamped = (column as usize).min(end - start);
            return u32::try_from(start + clamped).unwrap_or(u32::MAX);
        }
        let table = self.utf16_tables[line].get_or_insert_with(|| {
            let line_text = &self.source[start..end];
            let mut offsets = Vec::with_capacity(line_text.len() + 1);
            for (rel, ch) in line_text.char_indices() {
                let abs = u32::try_from(start + rel).unwrap_or(u32::MAX);
                for _ in 0..ch.len_utf16() {
                    offsets.push(abs);
                }
            }
            offsets.push(u32::try_from(end).unwrap_or(u32::MAX));
            offsets
        });
        table
            .get(column as usize)
            .copied()
            .unwrap_or_else(|| u32::try_from(end).unwrap_or(u32::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_table_handles_ascii_bmp_and_surrogate_pairs() {
        // Line 0: "a😀bé\n" -> bytes: a(0), 😀(1..5), b(5), é(6..8), \n(8..9)
        // UTF-16 cols on line 0: 0->0, 1->1, 2->1, 3->5, 4->6, 5->8
        let src = "a😀bé\nxyz";
        let mut tbl = LineTable::new(src);
        assert_eq!(tbl.offset_at(0, 0), 0);
        assert_eq!(tbl.offset_at(0, 1), 1);
        assert_eq!(tbl.offset_at(0, 3), 5);
        assert_eq!(tbl.offset_at(0, 4), 6);
        assert_eq!(tbl.offset_at(0, 5), 8);
        assert_eq!(tbl.offset_at(1, 0), 9);
        assert_eq!(tbl.offset_at(1, 2), 11);
        assert_eq!(tbl.offset_at(1, 99), 12);
    }

    #[test]
    fn codegen_with_map_builds_monotonic_anchors_for_single_line_input() {
        let src = "var a=1;var b=2;console.log(a+b);";
        let analyzed = prism::analyze_file(Path::new("m.js"), src, |unit| {
            codegen_with_map(src, unit.program, true)
        });
        let (code, map) = analyzed.value;
        assert!(code.contains("console.log"), "{code}");
        let map = map.expect("expected PrettyMap");
        assert!(!map.anchors.is_empty());
        assert!(map.anchors.windows(2).all(|w| w[0].0 <= w[1].0));
    }
}
