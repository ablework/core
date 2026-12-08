//! Detection and selective cleanup of high-density invisible Unicode stego payloads.
//!
//! Malicious loaders (GlassWorm, StegaBin, StegCloak, PUA preinstallers) hide
//! payloads inside Variation Selectors (`U+FE00..FE0F`, `U+E0100..E01EF`),
//! Unicode Tags (`U+E0000..E007F`), Private Use Area code points, and binary
//! zero-width runs.
//!
//! To avoid corrupting legitimate Unicode text (such as `"❤️"` or PUA icon
//! fonts) or destroying live GlassWorm payloads before `passes::unpack` decodes
//! them, this pass:
//! 1. Only triggers on high-density runs (`>= 8` consecutive stego chars, OR
//!    `>= 8` stego chars making up at least 50% of the literal/comment);
//! 2. Emits a structured `unicode-stego` [`Issue`] with a decoded byte preview;
//! 3. Strips flagged runs from comments unconditionally, and from strings or
//!    template quasis only when the module has no decoder API markers.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};

use crate::edits::Edit;
use crate::transform::{Issue, Stats};
use prism::SyntaxUnit;

const MIN_STEGO_RUN: usize = 8;

pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    issues: &mut Vec<Issue>,
) {
    // Fast skip when pure ASCII.
    if unit.source.is_ascii() {
        return;
    }

    let sanitize_literals = !has_decoder_apis(unit.source);

    for comment in unit.comments {
        let span = comment.span;
        let start = span.start as usize;
        let end = (span.end as usize).min(unit.source.len());
        if start >= end {
            continue;
        }
        let Some(text) = unit.source.get(start..end) else {
            continue;
        };
        if let Some(report) = analyze_stego(text) {
            issues.push(Issue::new(
                "unicode-stego",
                format!(
                    "InvisibleUnicodePayload ({}, {} chars): {}",
                    report.kind, report.count, report.preview
                ),
                span.start,
                span.end,
            ));
            let cleaned: String = text.chars().filter(|&ch| !is_stego(ch)).collect();
            if cleaned != text {
                edits.push(Edit::new(span.start, span.end, cleaned));
                stats.strings += 1;
            }
        }
    }

    let mut visitor = Visitor {
        source: unit.source,
        sanitize_literals,
        edits,
        stats,
        issues,
    };
    visitor.visit_program(unit.program);
}

struct Visitor<'a, 'b> {
    source: &'a str,
    sanitize_literals: bool,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    issues: &'b mut Vec<Issue>,
}

impl<'a> Visit<'a> for Visitor<'_, '_> {
    fn visit_string_literal(&mut self, literal: &StringLiteral<'a>) {
        let Some(value) = literal.value.as_str() else {
            return;
        };
        if let Some(report) = analyze_stego(value) {
            self.issues.push(Issue::new(
                "unicode-stego",
                format!(
                    "InvisibleUnicodePayload ({}, {} chars): {}",
                    report.kind, report.count, report.preview
                ),
                literal.span.start,
                literal.span.end,
            ));
            if self.sanitize_literals {
                let cleaned: String = value.chars().filter(|&ch| !is_stego(ch)).collect();
                if cleaned != value {
                    let rendered =
                        serde_json::to_string(&cleaned).unwrap_or_else(|_| "\"\"".to_owned());
                    self.edits
                        .push(Edit::new(literal.span.start, literal.span.end, rendered));
                    self.stats.strings += 1;
                }
            }
        }
        walk::walk_string_literal(self, literal);
    }

    fn visit_template_element(&mut self, element: &TemplateElement<'a>) {
        let text = element
            .value
            .cooked
            .as_ref()
            .and_then(|c| c.as_str())
            .unwrap_or_else(|| element.value.raw.as_str());
        if let Some(report) = analyze_stego(text) {
            self.issues.push(Issue::new(
                "unicode-stego",
                format!(
                    "InvisibleUnicodePayload ({}, {} chars): {}",
                    report.kind, report.count, report.preview
                ),
                element.span.start,
                element.span.end,
            ));
            if self.sanitize_literals {
                let raw = element.value.raw.as_str();
                let start = element.span.start as usize;
                let end = element.span.end as usize;
                if end <= self.source.len() && start < end && &self.source[start..end] == raw {
                    let cleaned: String = raw.chars().filter(|&ch| !is_stego(ch)).collect();
                    if cleaned != raw {
                        self.edits
                            .push(Edit::new(element.span.start, element.span.end, cleaned));
                        self.stats.strings += 1;
                    }
                }
            }
        }
        walk::walk_template_element(self, element);
    }
}

fn has_decoder_apis(source: &str) -> bool {
    const MARKERS: [&str; 10] = [
        "codePointAt",
        "charCodeAt",
        "Buffer",
        "TextEncoder",
        "fromCodePoint",
        "fromCharCode",
        "eval",
        "Function",
        "escape",
        "encodeURIComponent",
    ];
    MARKERS.iter().any(|marker| source.contains(marker))
}

struct StegoReport {
    kind: &'static str,
    count: usize,
    preview: String,
}

fn analyze_stego(text: &str) -> Option<StegoReport> {
    if text.is_ascii() {
        return None;
    }
    let mut total_chars = 0usize;
    let mut total_stego = 0usize;
    let mut cur_run = 0usize;
    let mut max_run = 0usize;
    for ch in text.chars() {
        total_chars += 1;
        if is_stego(ch) {
            total_stego += 1;
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    if max_run < MIN_STEGO_RUN && !(total_stego >= MIN_STEGO_RUN && total_stego * 2 >= total_chars)
    {
        return None;
    }

    let mut vs_bytes = Vec::new();
    let mut tag_bytes = Vec::new();
    let mut zw_bits = Vec::new();
    let mut pua_min = u32::MAX;
    let mut pua_max = 0u32;
    let mut pua_count = 0usize;

    let has_zwnj = text.chars().any(|c| c == '\u{200C}');
    for ch in text.chars() {
        let cp = ch as u32;
        match cp {
            0xFE00..=0xFE0F => vs_bytes.push((cp - 0xFE00) as u8),
            0xE0100..=0xE01EF => vs_bytes.push((cp - 0xE0100 + 16) as u8),
            0xE0000..=0xE007F => tag_bytes.push((cp - 0xE0000) as u8),
            0x200B => zw_bits.push(0u8),
            0x200C => zw_bits.push(1u8),
            0x200D if !has_zwnj => zw_bits.push(1u8),
            0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD => {
                pua_count += 1;
                pua_min = pua_min.min(cp);
                pua_max = pua_max.max(cp);
            }
            _ => {}
        }
    }

    if vs_bytes.len() >= MIN_STEGO_RUN {
        return Some(StegoReport {
            kind: "variation-selectors",
            count: vs_bytes.len(),
            preview: format_byte_preview(&vs_bytes),
        });
    }
    if tag_bytes.len() >= MIN_STEGO_RUN {
        return Some(StegoReport {
            kind: "unicode-tags",
            count: tag_bytes.len(),
            preview: format_byte_preview(&tag_bytes),
        });
    }
    if zw_bits.len() >= MIN_STEGO_RUN {
        let mut packed = Vec::with_capacity(zw_bits.len() / 8);
        for chunk in zw_bits.as_chunks::<8>().0 {
            let mut byte = 0u8;
            for &bit in chunk {
                byte = (byte << 1) | bit;
            }
            packed.push(byte);
        }
        return Some(StegoReport {
            kind: "zero-width-binary",
            count: zw_bits.len(),
            preview: format_byte_preview(&packed),
        });
    }
    if pua_count >= MIN_STEGO_RUN {
        return Some(StegoReport {
            kind: "pua-run",
            count: pua_count,
            preview: format!("U+{pua_min:04X}..U+{pua_max:04X}"),
        });
    }
    Some(StegoReport {
        kind: "invisible-unicode",
        count: total_stego,
        preview: format!("{total_stego} stego chars"),
    })
}

fn format_byte_preview(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && text
            .chars()
            .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    {
        let mut out = String::new();
        for ch in text.chars() {
            if out.len() >= 96 {
                out.push_str("...");
                break;
            }
            match ch {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                _ => out.push(ch),
            }
        }
        return out;
    }
    let hex: Vec<String> = bytes.iter().take(16).map(|b| format!("{b:02x}")).collect();
    if bytes.len() > 16 {
        format!("hex:{}...", hex.join(" "))
    } else {
        format!("hex:{}", hex.join(" "))
    }
}

fn is_stego(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    ) || ('\u{E000}'..='\u{F8FF}').contains(&ch)
        || ('\u{F0000}'..='\u{FFFFD}').contains(&ch)
        || ('\u{100000}'..='\u{10FFFD}').contains(&ch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edits::apply;
    use crate::transform::Stats;
    use std::path::Path;

    fn encode_variation_selectors(payload: &str) -> String {
        payload
            .bytes()
            .filter_map(|b| {
                let cp = if b < 16 {
                    0xFE00 + u32::from(b)
                } else {
                    0xE0100 + u32::from(b - 16)
                };
                char::from_u32(cp)
            })
            .collect()
    }

    #[test]
    fn preserves_legitimate_emoji_variation_selectors_and_single_pua() {
        let source = "var heart = \"\u{2764}\u{FE0F}\"; var icon = \"\u{E001}\";\n";
        let analyzed = prism::analyze_file(Path::new("t.js"), source, |unit| {
            let mut edits = Vec::new();
            let mut stats = Stats::default();
            let mut issues = Vec::new();
            run(unit, &mut edits, &mut stats, &mut issues);
            (apply(source, &edits), issues)
        });
        assert_eq!(analyzed.value.0, source);
        assert!(analyzed.value.1.is_empty(), "{:?}", analyzed.value.1);
    }

    #[test]
    fn emits_decoded_preview_and_strips_non_decoder_stego_run() {
        let encoded = encode_variation_selectors("secret_tag!");
        let source = format!("var a = \"ok{encoded}\";\n");
        let analyzed = prism::analyze_file(Path::new("t.js"), &source, |unit| {
            let mut edits = Vec::new();
            let mut stats = Stats::default();
            let mut issues = Vec::new();
            run(unit, &mut edits, &mut stats, &mut issues);
            (apply(&source, &edits), issues)
        });
        assert!(analyzed.value.0.contains("\"ok\""), "{}", analyzed.value.0);
        assert!(
            analyzed
                .value
                .1
                .iter()
                .any(|i| i.kind == "unicode-stego" && i.detail.contains("secret_tag!")),
            "{:?}",
            analyzed.value.1
        );
    }

    #[test]
    fn strips_unicode_tag_stego_run_from_strings_and_comments() {
        let tags: String = "hidden_cmd"
            .bytes()
            .filter_map(|b| char::from_u32(0xE0000 + u32::from(b)))
            .collect();
        let source = format!("// comment{tags}\nvar a = \"ok{tags}\";\n");
        let analyzed = prism::analyze_file(Path::new("t.js"), &source, |unit| {
            let mut edits = Vec::new();
            let mut stats = Stats::default();
            let mut issues = Vec::new();
            run(unit, &mut edits, &mut stats, &mut issues);
            (apply(&source, &edits), issues)
        });
        assert!(analyzed.value.0.contains("\"ok\""), "{}", analyzed.value.0);
        assert!(
            analyzed.value.0.contains("// comment\n"),
            "{}",
            analyzed.value.0
        );
        assert_eq!(analyzed.value.1.len(), 2, "{:?}", analyzed.value.1);
        assert!(
            analyzed
                .value
                .1
                .iter()
                .all(|i| i.detail.contains("hidden_cmd")),
            "{:?}",
            analyzed.value.1
        );
    }
}
