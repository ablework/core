//! Canonicalizes invisible/zero-width Unicode identifiers and `\uXXXX`
//! identifier escapes using scope-accurate `oxc_semantic` resolution.

use std::collections::BTreeSet;

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::SymbolId;
use oxc_span::Span;

use crate::edits::Edit;
use crate::transform::Stats;
use prism::SyntaxUnit;

fn is_invisible_or_filler(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2060}'..='\u{2064}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_trojan_bidi(ch: char) -> bool {
    matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Compact UTS #39 confusable / homoglyph skeleton mapping for Cyrillic,
/// Greek, Fullwidth ASCII, and Mathematical Alphanumeric Latin lookalikes.
fn confusable_ascii_skeleton(ch: char) -> Option<char> {
    match ch {
        // Cyrillic lookalikes
        '\u{0430}' => Some('a'), // а
        '\u{0441}' => Some('c'), // с
        '\u{0435}' => Some('e'), // е
        '\u{0456}' => Some('i'), // і
        '\u{0458}' => Some('j'), // ј
        '\u{043E}' => Some('o'), // о
        '\u{0440}' => Some('p'), // р
        '\u{0455}' => Some('s'), // ѕ
        '\u{0445}' => Some('x'), // х
        '\u{0443}' => Some('y'), // у
        '\u{0410}' => Some('A'), // А
        '\u{0412}' => Some('B'), // В
        '\u{0421}' => Some('C'), // С
        '\u{0415}' => Some('E'), // Е
        '\u{041D}' => Some('H'), // Н
        '\u{0406}' => Some('I'), // І
        '\u{041A}' => Some('K'), // К
        '\u{041C}' => Some('M'), // М
        '\u{041E}' => Some('O'), // О
        '\u{0420}' => Some('P'), // Р
        '\u{0422}' => Some('T'), // Т
        '\u{0425}' => Some('X'), // Х
        '\u{04AE}' => Some('Y'), // Ү
        // Greek lookalikes
        '\u{03B1}' => Some('a'), // α
        '\u{03B5}' => Some('e'), // ε
        '\u{03B9}' => Some('i'), // ι
        '\u{03BA}' => Some('k'), // κ
        '\u{03BD}' => Some('v'), // ν
        '\u{03BF}' => Some('o'), // ο
        '\u{03C1}' => Some('p'), // ρ
        '\u{03C4}' => Some('t'), // τ
        '\u{03C5}' => Some('u'), // υ
        '\u{03C7}' => Some('x'), // χ
        '\u{0391}' => Some('A'), // Α
        '\u{0392}' => Some('B'), // Β
        '\u{0395}' => Some('E'), // Ε
        '\u{0396}' => Some('Z'), // Ζ
        '\u{0397}' => Some('H'), // Η
        '\u{0399}' => Some('I'), // Ι
        '\u{039A}' => Some('K'), // Κ
        '\u{039C}' => Some('M'), // Μ
        '\u{039D}' => Some('N'), // Ν
        '\u{039F}' => Some('O'), // Ο
        '\u{03A1}' => Some('P'), // Ρ
        '\u{03A4}' => Some('T'), // Τ
        '\u{03A5}' => Some('Y'), // Υ
        '\u{03A7}' => Some('X'), // Χ
        // Fullwidth Latin & digits
        '\u{FF21}'..='\u{FF3A}' => Some(((ch as u32 - 0xFF21) as u8 + b'A') as char),
        '\u{FF41}'..='\u{FF5A}' => Some(((ch as u32 - 0xFF41) as u8 + b'a') as char),
        '\u{FF10}'..='\u{FF19}' => Some(((ch as u32 - 0xFF10) as u8 + b'0') as char),
        '\u{FF3F}' => Some('_'),
        // Mathematical Alphanumeric Symbols (Bold/Italic/Sans/Monospace Latin A-Z / a-z)
        '\u{1D400}'..='\u{1D6A3}' => {
            let offset = (ch as u32 - 0x1D400) % 52;
            if offset < 26 {
                Some((b'A' + offset as u8) as char)
            } else {
                Some((b'a' + (offset - 26) as u8) as char)
            }
        }
        _ => None,
    }
}

/// If `ident` contains UTS #39 confusable non-ASCII characters and maps cleanly
/// to a valid ASCII identifier skeleton, returns that ASCII skeleton.
fn confusable_skeleton_ident(ident: &str) -> Option<String> {
    if ident.is_ascii() {
        return None;
    }
    let mut has_confusable = false;
    let mut out = String::with_capacity(ident.len());
    for ch in ident.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mapped = confusable_ascii_skeleton(ch)?;
            has_confusable = true;
            out.push(mapped);
        }
    }
    if has_confusable && crate::util::is_identifier_name(&out) {
        Some(out)
    } else {
        None
    }
}

/// Renames invisible/filler Unicode bindings to clean ASCII names, unescapes
/// `\uXXXX` escapes in identifier spellings, and neutralizes Trojan Source
/// BiDi override characters (escaping them to `\uXXXX` in string/template
/// literals and `[U+XXXX]` in comments while preserving runtime semantics).
pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    // Fast skip: if the source is pure ASCII and has no `\u` escape, nothing to do.
    if unit.source.is_ascii() && !unit.source.contains("\\u") {
        return;
    }

    if unit.source.chars().any(is_trojan_bidi) {
        sanitize_trojan_bidi(unit, edits, stats);
    }

    // Collect every exported symbol so we never break module exports.
    let mut exported = BTreeSet::new();
    let mut export_scan = ExportScan {
        unit,
        exported: &mut exported,
    };
    export_scan.visit_program(unit.program);

    // Collect all existing identifier names to guarantee collision-free renames.
    let mut taken = BTreeSet::new();
    let scoping = unit.semantic.scoping();
    for sym in scoping.symbol_ids() {
        taken.insert(scoping.symbol_name(sym).to_owned());
    }

    // Map symbol_id -> (decl_spans, ref_spans) via AST walk so we have exact spans.
    let mut decl_spans: std::collections::BTreeMap<SymbolId, Vec<Span>> =
        std::collections::BTreeMap::new();
    let mut ref_spans: std::collections::BTreeMap<
        SymbolId,
        std::collections::BTreeMap<(u32, u32), bool>,
    > = std::collections::BTreeMap::new();
    let mut skip_shorthand: BTreeSet<SymbolId> = BTreeSet::new();
    let mut span_scan = SpanScan {
        unit,
        decl_spans: &mut decl_spans,
        ref_spans: &mut ref_spans,
        skip_shorthand: &mut skip_shorthand,
        taken: &mut taken,
    };
    span_scan.visit_program(unit.program);

    let mut total_local_bindings = 0usize;
    let mut non_ascii_symbol_bindings = 0usize;
    for &sym in decl_spans.keys() {
        if exported.contains(&sym) {
            continue;
        }
        total_local_bindings += 1;
        let decoded = scoping.symbol_name(sym);
        if !decoded.is_ascii()
            && !decoded.chars().any(is_invisible_or_filler)
            && confusable_skeleton_ident(decoded).is_none()
        {
            non_ascii_symbol_bindings += 1;
        }
    }
    let rename_emoji_bindings =
        total_local_bindings > 0 && non_ascii_symbol_bindings * 2 > total_local_bindings;

    let mut counter = 0usize;
    for (&sym, decls) in &decl_spans {
        if exported.contains(&sym) || skip_shorthand.contains(&sym) {
            continue;
        }
        let decoded = scoping.symbol_name(sym);
        let has_invisible = decoded.chars().any(is_invisible_or_filler);
        let homoglyph_skeleton = (!has_invisible)
            .then(|| confusable_skeleton_ident(decoded))
            .flatten();
        let is_non_ascii_symbol = rename_emoji_bindings
            && !has_invisible
            && homoglyph_skeleton.is_none()
            && !decoded.is_ascii();
        let has_escape = decls.iter().any(|sp| {
            unit.source
                .get(sp.start as usize..sp.end as usize)
                .is_some_and(|s| s.contains("\\u"))
        });
        let refs = ref_spans.get(&sym);
        let any_ref_escaped = refs.is_some_and(|map| {
            map.keys().any(|&(start, end)| {
                unit.source
                    .get(start as usize..end as usize)
                    .is_some_and(|s| s.contains("\\u"))
            })
        });

        if !has_invisible
            && homoglyph_skeleton.is_none()
            && !is_non_ascii_symbol
            && !has_escape
            && !any_ref_escaped
        {
            continue;
        }

        let target_name = if has_invisible {
            loop {
                let cand = format!("v{counter}");
                counter += 1;
                if taken.insert(cand.clone()) {
                    break cand;
                }
            }
        } else if let Some(skel) = homoglyph_skeleton {
            if !crate::util::is_js_reserved_word(&skel) && taken.insert(skel.clone()) {
                skel
            } else {
                loop {
                    let cand = format!("{skel}_u{counter}");
                    counter += 1;
                    if taken.insert(cand.clone()) {
                        break cand;
                    }
                }
            }
        } else if is_non_ascii_symbol {
            loop {
                let cand = format!("e{counter}");
                counter += 1;
                if taken.insert(cand.clone()) {
                    break cand;
                }
            }
        } else {
            // Pure `\uXXXX` escape of an ordinary identifier: decode to its real name.
            decoded.to_owned()
        };

        let mut changed = false;
        for &decl_span in decls {
            let raw = unit
                .source
                .get(decl_span.start as usize..decl_span.end as usize)
                .unwrap_or("");
            if raw != target_name {
                edits.push(Edit::new(
                    decl_span.start,
                    decl_span.end,
                    target_name.clone(),
                ));
                changed = true;
            }
        }
        if changed {
            stats.constants += 1;
        }
        if let Some(map) = refs {
            for (&(start, end), &is_shorthand) in map {
                let r = unit.source.get(start as usize..end as usize).unwrap_or("");
                if r != target_name {
                    let replacement = if is_shorthand {
                        format!("{r}: {target_name}")
                    } else {
                        target_name.clone()
                    };
                    edits.push(Edit::new(start, end, replacement));
                }
            }
        }
    }
}

fn sanitize_trojan_bidi(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    for comment in &unit.program.comments {
        let start = comment.span.start as usize;
        let end = (comment.span.end as usize).min(unit.source.len());
        if let Some(slice) = unit.source.get(start..end) {
            for (rel, ch) in slice.char_indices() {
                if is_trojan_bidi(ch) {
                    let s = u32::try_from(start + rel).unwrap_or(0);
                    let e = u32::try_from(start + rel + ch.len_utf8()).unwrap_or(s);
                    edits.push(Edit::new(s, e, format!("[U+{:04X}]", ch as u32)));
                    stats.constants += 1;
                }
            }
        }
    }
    let mut scan = BidiLiteralScan {
        source: unit.source,
        edits,
        stats,
    };
    scan.visit_program(unit.program);
}

struct BidiLiteralScan<'a, 'b> {
    source: &'a str,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl BidiLiteralScan<'_, '_> {
    fn escape_span(&mut self, span: Span) {
        let start = span.start as usize;
        let end = (span.end as usize).min(self.source.len());
        let Some(slice) = self.source.get(start..end) else {
            return;
        };
        for (rel, ch) in slice.char_indices() {
            if is_trojan_bidi(ch) {
                let s = u32::try_from(start + rel).unwrap_or(0);
                let e = u32::try_from(start + rel + ch.len_utf8()).unwrap_or(s);
                self.edits
                    .push(Edit::new(s, e, format!("\\u{:04x}", ch as u32)));
                self.stats.constants += 1;
            }
        }
    }
}

impl<'a> Visit<'a> for BidiLiteralScan<'_, '_> {
    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        self.escape_span(lit.span);
    }

    fn visit_template_literal(&mut self, tpl: &TemplateLiteral<'a>) {
        for quasi in &tpl.quasis {
            self.escape_span(quasi.span);
        }
        walk::walk_template_literal(self, tpl);
    }
}

struct ExportScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    exported: &'b mut BTreeSet<SymbolId>,
}

impl<'a> Visit<'a> for ExportScan<'a, '_> {
    fn visit_export_named_declaration(&mut self, decl: &ExportNamedDeclaration<'a>) {
        // Any binding inside an `export ...` declaration or specifier list is preserved.
        let mut inner = BindingCollector {
            syms: self.exported,
        };
        walk::walk_export_named_declaration(&mut inner, decl);
        for spec in &decl.specifiers {
            let name = spec.local.name().as_str();
            for sym in self.unit.semantic.scoping().symbol_ids() {
                if self.unit.semantic.scoping().symbol_name(sym) == name {
                    self.exported.insert(sym);
                }
            }
        }
        walk::walk_export_named_declaration(self, decl);
    }

    fn visit_export_default_declaration(&mut self, decl: &ExportDefaultDeclaration<'a>) {
        let mut inner = BindingCollector {
            syms: self.exported,
        };
        walk::walk_export_default_declaration(&mut inner, decl);
        walk::walk_export_default_declaration(self, decl);
    }
}

struct BindingCollector<'b> {
    syms: &'b mut BTreeSet<SymbolId>,
}

impl<'a> Visit<'a> for BindingCollector<'_> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(s) = id.symbol_id.get() {
            self.syms.insert(s);
        }
    }
}

struct SpanScan<'a, 'b> {
    unit: &'b SyntaxUnit<'a, 'b>,
    decl_spans: &'b mut std::collections::BTreeMap<SymbolId, Vec<Span>>,
    ref_spans:
        &'b mut std::collections::BTreeMap<SymbolId, std::collections::BTreeMap<(u32, u32), bool>>,
    skip_shorthand: &'b mut BTreeSet<SymbolId>,
    taken: &'b mut BTreeSet<String>,
}

impl<'a> Visit<'a> for SpanScan<'a, '_> {
    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if let Some(sym) = id.symbol_id.get() {
            self.decl_spans.entry(sym).or_default().push(id.span);
        }
    }

    fn visit_binding_property(&mut self, prop: &BindingProperty<'a>) {
        if prop.shorthand {
            let ident = match &prop.value {
                BindingPattern::BindingIdentifier(id) => Some(id),
                BindingPattern::AssignmentPattern(ap) => match &ap.left {
                    BindingPattern::BindingIdentifier(id) => Some(id),
                    _ => None,
                },
                _ => None,
            };
            if let Some(id) = ident
                && let Some(sym) = id.symbol_id.get()
            {
                self.skip_shorthand.insert(sym);
            }
        }
        walk::walk_binding_property(self, prop);
    }

    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if prop.shorthand
            && let Expression::Identifier(id) = &prop.value
            && let Some(ref_id) = id.reference_id.get()
            && let Some(sym) = self
                .unit
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
        {
            self.ref_spans
                .entry(sym)
                .or_default()
                .insert((id.span.start, id.span.end), true);
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if let Some(ref_id) = id.reference_id.get() {
            if let Some(sym) = self
                .unit
                .semantic
                .scoping()
                .get_reference(ref_id)
                .symbol_id()
            {
                self.ref_spans
                    .entry(sym)
                    .or_default()
                    .entry((id.span.start, id.span.end))
                    .or_insert(false);
            } else {
                self.taken.insert(id.name.as_str().to_owned());
            }
        }
    }
}
