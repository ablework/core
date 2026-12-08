//! Deterministic source edits applied to a parsed module.
//!
//! Transforms never rewrite the AST. They record byte spans and replacement text,
//! then splice the original source once. Overlapping edits are resolved in favour
//! of the outermost span so a pruned branch beats a fold inside it.

use oxc_span::Span;

/// Provenance tag explaining why an [`Edit`] was emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EditReason {
    #[default]
    Rewrite,
    /// Splices raw source from a kept subtree; deferred if an inner edit exists.
    SlicePreserving,
    DeadOpaqueBranch,
    /// Replaces an `if`/ternary with raw source of the taken branch; defers on inner edits
    /// and accounts for sinks discarded in the untaken arm.
    DeadBranchSlice,
    StringScaffold,
    UnreachableDead,
    AntiDebug,
    CffScaffold,
}

impl EditReason {
    #[must_use]
    pub const fn is_slice_preserving(self) -> bool {
        matches!(self, Self::SlicePreserving | Self::DeadBranchSlice)
    }

    #[must_use]
    pub const fn may_drop_host_sinks(self) -> bool {
        matches!(
            self,
            Self::DeadOpaqueBranch
                | Self::DeadBranchSlice
                | Self::StringScaffold
                | Self::UnreachableDead
                | Self::AntiDebug
                | Self::CffScaffold
        )
    }
}

/// One replacement in the original source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edit {
    pub start: u32,
    pub end: u32,
    pub text: String,
    pub reason: EditReason,
}

impl Edit {
    #[must_use]
    pub fn new(start: u32, end: u32, text: impl Into<String>) -> Self {
        Self {
            start,
            end,
            text: text.into(),
            reason: EditReason::Rewrite,
        }
    }

    #[must_use]
    pub const fn with_reason(mut self, reason: EditReason) -> Self {
        self.reason = reason;
        self
    }

    #[must_use]
    pub const fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Sorts, de-duplicates, and resolves overlapping edits.
///
/// Most outer edits beat nested ones (e.g. a folded call beats a folded
/// sub-expression, and a dead-branch removal beats edits inside the dead arm).
/// An outer [`EditReason::SlicePreserving`] edit that copies raw text from a
/// kept subtree is deferred whenever a strictly inner edit exists so the inner
/// edit lands cleanly first and the outer rewrite applies on the next round.
#[must_use]
pub fn normalize(mut edits: Vec<Edit>) -> Vec<Edit> {
    edits.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.len().cmp(&left.len()))
            .then_with(|| left.end.cmp(&right.end))
    });
    edits.dedup_by(|left, right| left.start == right.start && left.end == right.end);
    let mut kept: Vec<Edit> = Vec::with_capacity(edits.len());
    let mut cursor = 0u32;
    for idx in 0..edits.len() {
        let edit = &edits[idx];
        if edit.start < cursor {
            continue;
        }
        if edit.reason.is_slice_preserving() {
            let has_inner = edits[idx + 1..]
                .iter()
                .take_while(|other| other.start < edit.end)
                .any(|other| {
                    other.end <= edit.end && (other.start > edit.start || other.end < edit.end)
                });
            if has_inner {
                continue;
            }
        }
        cursor = edit.end;
        kept.push(edit.clone());
    }
    kept
}

/// Merges existing edit spans into sorted disjoint intervals for fast O(log E)
/// overlap queries by passes that must avoid clobbering prior edits in a round.
pub fn merge_spans(edits: &[Edit]) -> Vec<(u32, u32)> {
    let mut spans: Vec<(u32, u32)> = edits.iter().map(|e| (e.start, e.end)).collect();
    spans.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if let Some(last) = merged.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

/// True when `span` overlaps any interval in `merged` (produced by [`merge_spans`]).
pub fn overlaps_any(merged: &[(u32, u32)], span: Span) -> bool {
    let idx = merged.partition_point(|&(_, end)| end <= span.start);
    merged.get(idx).is_some_and(|&(start, _)| start < span.end)
}

/// One unchanged or replaced run inside a [`SpanMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    from_start: u32,
    from_end: u32,
    to_start: u32,
    to_end: u32,
    replaced: bool,
}

/// Mapping between the coordinates of a source and the text produced from it.
///
/// `forward_span` answers "where did this old span go?"; `inverse_span` answers
/// "what old text produced this new span?". A replacement maps its whole new
/// extent back to the old span it replaced, which is the useful answer for an
/// issue that points at a folded literal.
#[derive(Debug, Clone, Default)]
pub struct SpanMap {
    from_len: u32,
    to_len: u32,
    segments: Vec<Segment>,
}

impl SpanMap {
    #[must_use]
    pub fn identity(len: u32) -> Self {
        Self {
            from_len: len,
            to_len: len,
            segments: Vec::new(),
        }
    }

    fn unchanged(&self) -> bool {
        self.segments.is_empty() && self.from_len == self.to_len
    }

    /// Maps a span in the old text to the new text.
    #[must_use]
    pub fn forward_span(&self, span: Span) -> Span {
        if self.unchanged() {
            return span;
        }
        let start = self.forward_point(span.start);
        let end = if span.start == span.end {
            start
        } else {
            self.forward_end(span.end)
        };
        Span::new(start, end.max(start))
    }

    /// Maps a span in the new text back to the old text.
    #[must_use]
    pub fn inverse_span(&self, span: Span) -> Span {
        if self.unchanged() {
            return span;
        }
        // Binary search for a replacement segment containing `span`.
        // Note: empty deletion segments (`to_start == to_end`) can sit right at
        // `span.start`, so scan the small run of segments starting at or before
        // `span.start` whose `to_end >= span.start`.
        let mut idx = self
            .segments
            .partition_point(|segment| segment.to_end < span.start);
        while let Some(segment) = self.segments.get(idx) {
            if segment.to_start > span.start {
                break;
            }
            if segment.replaced && segment.to_start <= span.start && span.end <= segment.to_end {
                return Span::new(segment.from_start, segment.from_end);
            }
            idx += 1;
        }
        let start = self.inverse_point(span.start);
        let end = if span.start == span.end {
            start
        } else {
            self.inverse_end(span.end)
        };
        Span::new(start, end.max(start))
    }

    /// Returns true when the whole span was deleted by an edit.
    #[must_use]
    pub fn is_deleted(&self, span: Span) -> bool {
        let mut idx = self
            .segments
            .partition_point(|segment| segment.from_end < span.start);
        while let Some(segment) = self.segments.get(idx) {
            if segment.from_start > span.start {
                break;
            }
            if segment.replaced
                && segment.to_start == segment.to_end
                && segment.from_start <= span.start
                && span.end <= segment.from_end
            {
                return true;
            }
            idx += 1;
        }
        false
    }

    fn forward_point(&self, position: u32) -> u32 {
        let idx = self
            .segments
            .partition_point(|segment| segment.from_end <= position);
        if let Some(segment) = self.segments.get(idx)
            && segment.from_start <= position
            && position < segment.from_end
        {
            return if segment.replaced {
                segment.to_start
            } else {
                segment.to_start + (position - segment.from_start)
            };
        }
        if position == self.from_len {
            return self.to_len;
        }
        self.segments
            .last()
            .map_or(position, |segment| segment.to_end)
    }

    fn forward_end(&self, position: u32) -> u32 {
        let idx = self
            .segments
            .partition_point(|segment| segment.from_end < position);
        if let Some(segment) = self.segments.get(idx)
            && segment.from_start < position
            && position <= segment.from_end
        {
            return if segment.replaced {
                segment.to_end
            } else {
                segment.to_start + (position - segment.from_start)
            };
        }
        self.forward_point(position)
    }

    fn inverse_point(&self, position: u32) -> u32 {
        let idx = self
            .segments
            .partition_point(|segment| segment.to_end <= position);
        if let Some(segment) = self.segments.get(idx)
            && segment.to_start <= position
            && position < segment.to_end
        {
            return if segment.replaced {
                segment.from_start
            } else {
                segment.from_start + (position - segment.to_start)
            };
        }
        if position == self.to_len {
            return self.from_len;
        }
        self.segments
            .last()
            .map_or(position, |segment| segment.from_end)
    }

    fn inverse_end(&self, position: u32) -> u32 {
        let idx = self
            .segments
            .partition_point(|segment| segment.to_end < position);
        if let Some(segment) = self.segments.get(idx)
            && segment.to_start < position
            && position <= segment.to_end
        {
            return if segment.replaced {
                segment.from_end
            } else {
                segment.from_start + (position - segment.to_start)
            };
        }
        self.inverse_point(position)
    }
}

/// Applies edits and returns the mapping from the new text back to `source`.
#[must_use]
pub fn apply_with_map(source: &str, edits: &[Edit]) -> (String, SpanMap) {
    let from_len = u32::try_from(source.len()).unwrap_or(u32::MAX);
    if edits.is_empty() {
        return (source.to_owned(), SpanMap::identity(from_len));
    }
    let mut ordered = edits.to_vec();
    ordered.sort_by_key(|edit| edit.start);
    let mut out = String::with_capacity(source.len());
    let mut segments = Vec::new();
    let mut cursor = 0u32;
    for edit in ordered {
        if edit.start < cursor || edit.end > from_len {
            continue;
        }
        if cursor < edit.start {
            let to_start = u32::try_from(out.len()).unwrap_or(u32::MAX);
            out.push_str(&source[cursor as usize..edit.start as usize]);
            segments.push(Segment {
                from_start: cursor,
                from_end: edit.start,
                to_start,
                to_end: u32::try_from(out.len()).unwrap_or(u32::MAX),
                replaced: false,
            });
        }
        let to_start = u32::try_from(out.len()).unwrap_or(u32::MAX);
        // Two word characters must not touch: folding `case-0x1` to `0` would
        // otherwise produce the invalid token `case0`. The original source
        // always had the folded expression as a separate token, so inserting a
        // space before the replacement restores the boundary.
        if out.chars().last().is_some_and(is_word_char)
            && edit.text.chars().next().is_some_and(is_word_char)
            && !source[edit.start as usize..]
                .chars()
                .next()
                .is_some_and(is_word_char)
        {
            out.push(' ');
        }
        out.push_str(&edit.text);
        // Same protection on the right boundary: folding `!0in obj` to
        // `truein obj` or `(1)in obj` to `1in obj` would merge two tokens.
        if edit.text.chars().last().is_some_and(is_word_char)
            && source[edit.end as usize..]
                .chars()
                .next()
                .is_some_and(is_word_char)
            && !source[..edit.end as usize]
                .chars()
                .next_back()
                .is_some_and(is_word_char)
        {
            out.push(' ');
        }
        segments.push(Segment {
            from_start: edit.start,
            from_end: edit.end,
            to_start,
            to_end: u32::try_from(out.len()).unwrap_or(u32::MAX),
            replaced: true,
        });
        cursor = edit.end;
    }
    if cursor < from_len {
        let to_start = u32::try_from(out.len()).unwrap_or(u32::MAX);
        out.push_str(&source[cursor as usize..]);
        segments.push(Segment {
            from_start: cursor,
            from_end: from_len,
            to_start,
            to_end: u32::try_from(out.len()).unwrap_or(u32::MAX),
            replaced: false,
        });
    }
    let to_len = u32::try_from(out.len()).unwrap_or(u32::MAX);
    (
        out,
        SpanMap {
            from_len,
            to_len,
            segments,
        },
    )
}

/// Applies edits in one pass. Spans must come from `source`.
#[must_use]
pub fn apply(source: &str, edits: &[Edit]) -> String {
    apply_with_map(source, edits).0
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '$'
}
