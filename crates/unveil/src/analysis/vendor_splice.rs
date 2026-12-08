//! Detects trojanized vendor libraries where an obfuscated or sink-bearing
//! skimmer IIFE / payload is spliced onto a large benign host script (e.g.
//! `jquery.min.js` + appended Magecart tail IIFE).

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::GetSpan;
use serde::Serialize;

use prism::SyntaxUnit;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SpliceFinding {
    pub statement_index: usize,
    pub start: u32,
    pub end: u32,
    pub score: u32,
    pub reasons: Vec<String>,
}

/// Scans top-level statements for high-obfuscation/sink-bearing outlier slices
/// attached alongside a large benign host library body.
#[must_use]
pub fn detect_vendor_splices(unit: &SyntaxUnit<'_, '_>) -> Vec<SpliceFinding> {
    let body = &unit.program.body;
    if body.len() < 2 || unit.source.len() < 1500 {
        return Vec::new();
    }

    let mut scored = Vec::with_capacity(body.len());
    let mut benign_bytes = 0usize;
    let mut max_benign_stmt = 0usize;

    for (idx, stmt) in body.iter().enumerate() {
        let span = stmt.span();
        let text = crate::util::slice(unit.source, span);
        let mut metrics = StatementMetrics::default();
        metrics.visit_statement(stmt);
        let (score, reasons) = score_statement(text, &metrics);
        if score <= 2 && text.len() >= 1000 {
            benign_bytes += text.len();
            max_benign_stmt = max_benign_stmt.max(text.len());
        }
        scored.push((idx, span, score, reasons));
    }

    // Require a clear benign vendor bulk alongside the outlier splice.
    if max_benign_stmt < 1500 && benign_bytes < 2000 {
        return Vec::new();
    }

    let mut scores_sorted: Vec<u32> = scored.iter().map(|(_, _, s, _)| *s).collect();
    scores_sorted.sort_unstable();
    let baseline = scores_sorted[scores_sorted.len() / 4];

    let mut findings = Vec::new();
    for (idx, span, score, reasons) in scored {
        if score >= 6 && score >= baseline.saturating_mul(3).saturating_add(3) {
            findings.push(SpliceFinding {
                statement_index: idx,
                start: span.start,
                end: span.end,
                score,
                reasons,
            });
        }
    }
    findings
}

#[derive(Default)]
struct StatementMetrics {
    hex_obf_idents: usize,
    high_entropy_strings: usize,
    sinks: Vec<&'static str>,
}

impl<'a> Visit<'a> for StatementMetrics {
    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if id.name.as_str().starts_with("_0x") {
            self.hex_obf_idents += 1;
        }
    }

    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        if id.name.as_str().starts_with("_0x") {
            self.hex_obf_idents += 1;
        }
    }

    fn visit_string_literal(&mut self, lit: &StringLiteral<'a>) {
        if let Some(s) = lit.value.as_str() {
            if s.len() >= 48 && shannon_entropy(s.as_bytes()) >= 4.5 {
                self.high_entropy_strings += 1;
            }
            let lower = s.to_ascii_lowercase();
            if (lower.contains("card") || lower.contains("cvv") || lower.contains("checkout"))
                && !self.sinks.contains(&"payment-term")
            {
                self.sinks.push("payment-term");
            }
        }
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if let Expression::Identifier(id) = &call.callee {
            let name = id.name.as_str();
            if matches!(name, "eval" | "atob" | "fetch") && !self.sinks.contains(&name) {
                self.sinks.push(match name {
                    "eval" => "eval",
                    "atob" => "atob",
                    _ => "fetch",
                });
            }
        } else if let Expression::StaticMemberExpression(m) = &call.callee {
            let prop = m.property.name.as_str();
            if prop == "sendBeacon" && !self.sinks.contains(&"sendBeacon") {
                self.sinks.push("sendBeacon");
            }
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_new_expression(&mut self, expr: &NewExpression<'a>) {
        if let Expression::Identifier(id) = &expr.callee {
            match id.name.as_str() {
                "Function" => push_unique(&mut self.sinks, "Function"),
                "WebSocket" => push_unique(&mut self.sinks, "WebSocket"),
                "RTCPeerConnection" => push_unique(&mut self.sinks, "RTCPeerConnection"),
                "XMLHttpRequest" => push_unique(&mut self.sinks, "XMLHttpRequest"),
                _ => {}
            }
        }
        walk::walk_new_expression(self, expr);
    }
}

fn push_unique(list: &mut Vec<&'static str>, item: &'static str) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn score_statement(text: &str, metrics: &StatementMetrics) -> (u32, Vec<String>) {
    let mut score = 0u32;
    let mut reasons = Vec::new();
    let hex_escapes = text.matches("\\x").count() + text.matches("\\u").count();
    if hex_escapes >= 8 {
        score += 4;
        reasons.push(format!("{hex_escapes} hex/unicode escapes"));
    }
    if metrics.hex_obf_idents >= 4 {
        score += 4;
        reasons.push(format!("{} _0x identifiers", metrics.hex_obf_idents));
    }
    if metrics.high_entropy_strings >= 1 {
        score += 2;
        reasons.push(format!(
            "{} high-entropy string(s)",
            metrics.high_entropy_strings
        ));
    }
    if !metrics.sinks.is_empty() {
        let sink_pts = (metrics.sinks.len() as u32) * 2;
        score += sink_pts;
        reasons.push(format!("sinks: {}", metrics.sinks.join(",")));
    }
    (score, reasons)
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
