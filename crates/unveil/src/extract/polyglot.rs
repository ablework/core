//! Pre-parser polyglot container sniffer and JS payload carver
//! (`GIF89a`, JPEG, PNG, PDF, and HTML/SVG).

use std::path::Path;

use serde::Serialize;

use crate::extract::html::{decode_png_lsb, extract_from_html};
use crate::extract::inflate::inflate_zlib;

const MAX_POLYGLOT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[expect(
    clippy::enum_variant_names,
    reason = "public serde-serialized polyglot kind names match report schema"
)]
pub enum PolyglotKind {
    GifJs,
    JpegJs,
    PngJs,
    PdfJs,
    HtmlJs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolyglotResult {
    pub kind: PolyglotKind,
    pub detail: String,
    pub payloads: Vec<String>,
}

/// Inspects raw input bytes for non-JS container headers (`GIF89a`, JPEG, PNG,
/// `%PDF-`, or HTML/SVG) carrying embedded JavaScript and carves valid JS.
#[must_use]
pub fn detect_and_carve(bytes: &[u8]) -> Option<PolyglotResult> {
    if bytes.is_empty() || bytes.len() > MAX_POLYGLOT_BYTES {
        return None;
    }
    if bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a") {
        return carve_gif_js(bytes);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return carve_jpeg_js(bytes);
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n']) {
        return carve_png_js(bytes);
    }
    if bytes.starts_with(b"%PDF-") {
        return carve_pdf_js(bytes);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let lower_trim = text
            .trim_start()
            .get(..16)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if lower_trim.starts_with("<!doctype")
            || lower_trim.starts_with("<html")
            || lower_trim.starts_with("<svg")
            || lower_trim.starts_with("<script")
        {
            let extracted = extract_from_html(text);
            let payloads: Vec<String> = extracted.into_iter().map(|e| e.code).collect();
            if !payloads.is_empty() {
                return Some(PolyglotResult {
                    kind: PolyglotKind::HtmlJs,
                    detail: format!(
                        "extracted {} script(s) from HTML/SVG wrapper",
                        payloads.len()
                    ),
                    payloads,
                });
            }
        }
    }
    None
}

fn carve_gif_js(bytes: &[u8]) -> Option<PolyglotResult> {
    let mut payloads = Vec::new();
    // Classic `GIF89a/*...*/=1;<payload>` polyglot.
    if bytes.len() > 8
        && bytes[6..].starts_with(b"/*")
        && let Some(close) = find_bytes(&bytes[8..], b"*/")
    {
        let after = &bytes[8 + close + 2..];
        if let Ok(text) = std::str::from_utf8(after) {
            let candidate = strip_polyglot_dummy_assignment(text);
            if parses_js(&candidate) {
                payloads.push(candidate);
            }
        }
    }
    // Payload appended after GIF trailer byte `0x3B`.
    if payloads.is_empty()
        && let Some(semi) = bytes.iter().rposition(|&b| b == 0x3B)
        && semi + 1 < bytes.len()
        && let Ok(text) = std::str::from_utf8(&bytes[semi + 1..])
    {
        let trimmed = text.trim();
        if parses_js(trimmed) {
            payloads.push(trimmed.to_owned());
        }
    }
    (!payloads.is_empty()).then_some(PolyglotResult {
        kind: PolyglotKind::GifJs,
        detail: "GIF89a/GIF87a JavaScript polyglot".to_owned(),
        payloads,
    })
}

fn carve_jpeg_js(bytes: &[u8]) -> Option<PolyglotResult> {
    let mut payloads = Vec::new();
    if let Some(open) = find_bytes(bytes, b"/*")
        && let Some(close) = find_bytes(&bytes[open + 2..], b"*/")
    {
        let after = &bytes[open + 2 + close + 2..];
        let end = find_bytes_rev(after, &[0xFF, 0xD9]).unwrap_or(after.len());
        if let Ok(text) = std::str::from_utf8(&after[..end]) {
            let candidate = strip_polyglot_dummy_assignment(text);
            if parses_js(&candidate) {
                payloads.push(candidate);
            }
        }
    }
    // Trailing JS after JPEG EOI marker FF D9.
    if payloads.is_empty()
        && let Some(eoi) = find_bytes_rev(bytes, &[0xFF, 0xD9])
        && eoi + 2 < bytes.len()
        && let Ok(text) = std::str::from_utf8(&bytes[eoi + 2..])
    {
        let trimmed = text.trim();
        if parses_js(trimmed) {
            payloads.push(trimmed.to_owned());
        }
    }
    (!payloads.is_empty()).then_some(PolyglotResult {
        kind: PolyglotKind::JpegJs,
        detail: "JPEG JavaScript polyglot".to_owned(),
        payloads,
    })
}

fn carve_png_js(bytes: &[u8]) -> Option<PolyglotResult> {
    let mut payloads = Vec::new();
    let mut pos = 8usize;
    let mut after_iend = None;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end + 4 > bytes.len() {
            break;
        }
        let chunk = &bytes[data_start..data_end];
        if kind == b"tEXt"
            && let Some(nul) = chunk.iter().position(|&b| b == 0)
            && let Ok(text) = std::str::from_utf8(&chunk[nul + 1..])
        {
            let trimmed = text.trim();
            if trimmed.len() >= 8 && parses_js(trimmed) {
                payloads.push(trimmed.to_owned());
            }
        } else if kind == b"zTXt"
            && let Some(nul) = chunk.iter().position(|&b| b == 0)
            && nul + 2 < chunk.len()
            && chunk[nul + 1] == 0
            && let Ok(decompressed) = inflate_zlib(&chunk[nul + 2..], 1024 * 1024)
            && let Ok(text) = std::str::from_utf8(&decompressed)
        {
            let trimmed = text.trim();
            if trimmed.len() >= 8 && parses_js(trimmed) {
                payloads.push(trimmed.to_owned());
            }
        }
        pos = data_end + 4;
        if kind == b"IEND" {
            after_iend = Some(pos);
            break;
        }
    }
    if let Some(tail_start) = after_iend
        && tail_start < bytes.len()
        && let Ok(tail) = std::str::from_utf8(&bytes[tail_start..])
    {
        // GhostPoster hides loaders after `===` or plain trailing JS past IEND.
        let trimmed = tail
            .rsplit_once("===")
            .map_or(tail, |(_, after)| after)
            .trim();
        if parses_js(trimmed) {
            payloads.push(trimmed.to_owned());
        }
    }
    if payloads.is_empty()
        && let Some(lsb) = decode_png_lsb(bytes)
    {
        payloads.push(lsb);
    }
    (!payloads.is_empty()).then_some(PolyglotResult {
        kind: PolyglotKind::PngJs,
        detail: "PNG embedded/LSB JavaScript payload".to_owned(),
        payloads,
    })
}

fn carve_pdf_js(bytes: &[u8]) -> Option<PolyglotResult> {
    let text = String::from_utf8_lossy(bytes);
    let mut payloads = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find("/JS") {
        let after_kw = cursor + rel + 3;
        if let Some(next_ch) = text[after_kw..].chars().next()
            && (next_ch.is_ascii_alphanumeric() || next_ch == '_')
        {
            cursor = after_kw;
            continue;
        }
        let rest = text[after_kw..].trim_start();
        if let Some(lit) = rest.strip_prefix('(') {
            if let Some(decoded) = extract_pdf_literal_string(lit)
                && !decoded.trim().is_empty()
                && parses_js(decoded.trim())
            {
                payloads.push(decoded.trim().to_owned());
            }
        } else if let Some(hex_body) = rest.strip_prefix('<')
            && let Some(end) = hex_body.find('>')
            && let Some(decoded) = decode_pdf_hex_string(&hex_body[..end])
            && !decoded.trim().is_empty()
            && parses_js(decoded.trim())
        {
            payloads.push(decoded.trim().to_owned());
        }
        cursor = after_kw;
    }
    // Check `/FlateDecode` streams near `/JavaScript`
    let mut sc = 0usize;
    while let Some(rel) = bytes.get(sc..).and_then(|s| find_bytes(s, b"stream")) {
        let s_pos = sc + rel;
        let dict_start = s_pos.saturating_sub(256);
        let dict = String::from_utf8_lossy(&bytes[dict_start..s_pos]);
        let after_kw = s_pos + b"stream".len();
        let data_start = if bytes.get(after_kw..after_kw + 2) == Some(b"\r\n") {
            after_kw + 2
        } else if bytes.get(after_kw) == Some(&b'\n') {
            after_kw + 1
        } else {
            sc = after_kw;
            continue;
        };
        if let Some(end_rel) = bytes
            .get(data_start..)
            .and_then(|s| find_bytes(s, b"endstream"))
        {
            let stream_bytes = bytes[data_start..data_start + end_rel].trim_ascii_end();
            if dict.contains("/FlateDecode")
                && (dict.contains("/JS") || dict.contains("/JavaScript"))
                && let Ok(inflated) = inflate_zlib(stream_bytes, 1024 * 1024)
                && let Ok(s) = std::str::from_utf8(&inflated)
                && parses_js(s.trim())
            {
                payloads.push(s.trim().to_owned());
            }
            sc = data_start + end_rel + 9;
        } else {
            break;
        }
    }
    (!payloads.is_empty()).then_some(PolyglotResult {
        kind: PolyglotKind::PdfJs,
        detail: "PDF /JS embedded script".to_owned(),
        payloads,
    })
}

fn strip_polyglot_dummy_assignment(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('=') {
        let rest = rest.trim_start();
        if let Some((_, tail)) = rest.split_once(';') {
            return tail.trim().to_owned();
        }
        return rest.to_owned();
    }
    trimmed.to_owned()
}

fn extract_pdf_literal_string(s: &str) -> Option<String> {
    let mut out = String::new();
    let mut depth = 1usize;
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0C'),
                '(' => out.push('('),
                ')' => out.push(')'),
                '\\' => out.push('\\'),
                other => out.push(other),
            },
            '(' => {
                depth += 1;
                out.push('(');
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(out);
                }
                out.push(')');
            }
            other => out.push(other),
        }
    }
    None
}

fn decode_pdf_hex_string(hex: &str) -> Option<String> {
    let clean: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_chunks::<2>().0 {
        let hi = char::from(pair[0]).to_digit(16)? as u8;
        let lo = char::from(pair[1]).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    String::from_utf8(out).ok()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_bytes_rev(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

fn parses_js(source: &str) -> bool {
    if source.trim().is_empty() {
        return false;
    }
    let analyzed = prism::analyze_file(Path::new("polyglot.js"), source, |unit| {
        !unit.program.body.is_empty()
    });
    !analyzed.fatal_error && analyzed.diagnostics.is_empty() && analyzed.value
}
