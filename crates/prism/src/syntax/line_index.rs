//! Byte-offset to line/column mapping.
//!
//! Columns are 1-based and count UTF-16 code units, which is what LSP clients expect.
//! Byte offsets remain available for integrations that need exact source slicing.

use schema::finding::{Location, Point, TextSpan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineCol {
    /// 1-based line number.
    pub line: u32,
    /// 1-based UTF-16 column.
    pub column: u32,
    /// 0-based byte offset.
    pub offset: u32,
}

#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<u32>,
}

impl LineIndex {
    #[must_use]
    pub fn new(source: &str) -> Self {
        let mut line_starts = Vec::with_capacity(source.len() / 32 + 1);
        line_starts.push(0);
        for (offset, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                line_starts.push(offset as u32 + 1);
            }
        }
        Self { line_starts }
    }

    #[must_use]
    pub fn line_count(&self) -> usize {
        self.line_starts.len()
    }

    #[must_use]
    pub fn line_start(&self, line: u32) -> Option<u32> {
        if line == 0 {
            return None;
        }
        self.line_starts.get(line as usize - 1).copied()
    }

    /// Returns the 1-based line containing `offset`.
    #[must_use]
    pub fn line_of(&self, offset: u32) -> u32 {
        let index = self.line_starts.partition_point(|start| *start <= offset);
        (index.max(1)) as u32
    }

    /// Returns the full line text without its `\n`, `\r\n`, or `\r` ending.
    #[must_use]
    pub fn line_text<'a>(&self, source: &'a str, line: u32) -> Option<&'a str> {
        let start = self.line_start(line)? as usize;
        let end = self
            .line_starts
            .get(line as usize)
            .copied()
            .map(|next| next.saturating_sub(1) as usize)
            .unwrap_or(source.len());
        let mut text = source.get(start..end.min(source.len()))?;
        if let Some(stripped) = text.strip_suffix('\r') {
            text = stripped;
        }
        Some(text)
    }

    #[must_use]
    pub fn point(&self, source: &str, offset: u32) -> Point {
        let offset = offset.min(source.len() as u32);
        let line = self.line_of(offset);
        let start = self.line_start(line).unwrap_or(0) as usize;
        let end = (offset as usize).min(source.len());
        // Oxc spans always land on UTF-8 boundaries. Flooring here keeps malformed input
        // from panicking.
        let line_prefix = source.get(start..end).unwrap_or_default();
        let column = 1 + line_prefix.chars().map(char::len_utf16).sum::<usize>();
        Point {
            line,
            column: column as u32,
            offset,
        }
    }

    #[must_use]
    pub fn location(&self, source: &str, span: TextSpan) -> Location {
        let start = self.point(source, span.start);
        let end = self.point(source, span.end.max(span.start));
        Location { start, end }
    }

    #[must_use]
    pub fn line_col(&self, source: &str, offset: u32) -> LineCol {
        let point = self.point(source, offset);
        LineCol {
            line: point.line,
            column: point.column,
            offset: point.offset,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_offsets_and_crlf() {
        let source = "const a = 1;\r\nconst b = 'é';\n";
        let index = LineIndex::new(source);
        assert_eq!(index.line_count(), 3);
        let second = source.find("const b").unwrap() as u32;
        let line_col = index.line_col(source, second);
        assert_eq!((line_col.line, line_col.column), (2, 1));
        assert_eq!(index.line_text(source, 2), Some("const b = 'é';"));
        let quote = source.find('é').unwrap() as u32;
        assert_eq!(index.line_col(source, quote).column, 12);
    }

    #[test]
    fn end_of_file_is_last_line() {
        let source = "one\ntwo";
        let index = LineIndex::new(source);
        assert_eq!(index.line_of(source.len() as u32), 2);
    }
}
