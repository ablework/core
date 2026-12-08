//! Static HTML/SVG script & event-handler extractor and PNG Canvas LSB
//! steganography decoder.

use std::path::Path;

use serde::Serialize;

use crate::extract::data_uri::EmbeddedScript;
use crate::extract::inflate::inflate_zlib;
use crate::util::base64_decode_bytes;

const MAX_PNG_BYTES: usize = 16 * 1024 * 1024;
const MAX_PNG_PIXELS: usize = 2_000_000;
const MAX_LSB_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HtmlExtractedPayload {
    pub kind: String,
    pub source: String,
    pub code: String,
}

/// Extracts executable JavaScript from inline `<script>` tags, inline DOM/SVG
/// event handlers (`onload`, `onerror`, ...), and `<svg>` `<desc>`/`<path>`
/// payloads.
#[must_use]
pub fn extract_from_html(html: &str) -> Vec<HtmlExtractedPayload> {
    let mut out = Vec::new();
    extract_script_tags(html, &mut out);
    extract_event_handlers(html, &mut out);
    extract_svg_blobs(html, &mut out);
    out
}

fn extract_script_tags(html: &str, out: &mut Vec<HtmlExtractedPayload>) {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut idx = 0usize;
    while let Some(rel) = lower[cursor..].find("<script") {
        let tag_start = cursor + rel;
        let after_kw = tag_start + "<script".len();
        if let Some(next_ch) = html[after_kw..].chars().next()
            && !next_ch.is_whitespace()
            && next_ch != '>'
        {
            cursor = after_kw;
            continue;
        }
        let Some(gt_rel) = html[after_kw..].find('>') else {
            break;
        };
        let attrs = &html[after_kw..after_kw + gt_rel];
        let body_start = after_kw + gt_rel + 1;
        let Some(end_rel) = lower[body_start..].find("</script") else {
            break;
        };
        let body = html[body_start..body_start + end_rel].trim();
        let attrs_lower = attrs.to_ascii_lowercase();
        let has_src = attrs_lower.contains("src=");
        let is_non_js = attrs_lower.contains("application/json")
            || attrs_lower.contains("application/ld+json")
            || attrs_lower.contains("importmap")
            || attrs_lower.contains("text/css");
        if !has_src && !is_non_js && !body.is_empty() && parses_as_js(body) {
            idx += 1;
            out.push(HtmlExtractedPayload {
                kind: "html-script".to_owned(),
                source: format!("script#{idx}"),
                code: body.to_owned(),
            });
        }
        cursor = body_start + end_rel + "</script".len();
    }
}

fn extract_event_handlers(html: &str, out: &mut Vec<HtmlExtractedPayload>) {
    const ATTRS: [&str; 6] = [
        "onload",
        "onerror",
        "onclick",
        "onmouseover",
        "onfocus",
        "onanimationstart",
    ];
    let lower = html.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for attr in ATTRS {
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(attr) {
            let start = pos + rel;
            pos = start + attr.len();
            if start > 0 && !bytes[start - 1].is_ascii_whitespace() {
                continue;
            }
            let rest = &html[start + attr.len()..];
            let trimmed = rest.trim_start();
            let Some(after_eq) = trimmed.strip_prefix('=') else {
                continue;
            };
            let after_eq = after_eq.trim_start();
            let raw_val = if let Some(quoted) = after_eq.strip_prefix('"') {
                quoted.split_once('"').map(|(v, _)| v)
            } else if let Some(quoted) = after_eq.strip_prefix('\'') {
                quoted.split_once('\'').map(|(v, _)| v)
            } else {
                None
            };
            let Some(raw) = raw_val else {
                continue;
            };
            let unescaped = unescape_html_entities(raw).trim().to_owned();
            if !unescaped.is_empty() && parses_as_js(&unescaped) {
                out.push(HtmlExtractedPayload {
                    kind: format!("html-{attr}"),
                    source: attr.to_owned(),
                    code: unescaped,
                });
            }
        }
    }
}

fn extract_svg_blobs(html: &str, out: &mut Vec<HtmlExtractedPayload>) {
    let lower = html.to_ascii_lowercase();
    // `<desc>...</desc>`
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find("<desc") {
        let start = cursor + rel;
        let Some(gt) = html[start..].find('>') else {
            break;
        };
        let body_start = start + gt + 1;
        let Some(end_rel) = lower[body_start..].find("</desc>") else {
            break;
        };
        let text = unescape_html_entities(html[body_start..body_start + end_rel].trim());
        if let Some(js) = maybe_carve_js_or_b64(&text) {
            out.push(HtmlExtractedPayload {
                kind: "svg-desc".to_owned(),
                source: "svg:desc".to_owned(),
                code: js,
            });
        }
        cursor = body_start + end_rel + 7;
    }

    // `<path ... d="...">` or base64 blobs with script content
    let mut pcur = 0usize;
    while let Some(rel) = lower[pcur..].find("<path") {
        let start = pcur + rel;
        let Some(gt) = html[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + gt];
        let tag_lower = &lower[start..start + gt];
        if let Some(d_rel) = tag_lower.find(" d=\"") {
            let val_start = d_rel + 4;
            if let Some(val_end) = tag[val_start..].find('"') {
                let candidate = &tag[val_start..val_start + val_end];
                if let Some(js) = maybe_carve_js_or_b64(candidate) {
                    out.push(HtmlExtractedPayload {
                        kind: "svg-path".to_owned(),
                        source: "svg:path@d".to_owned(),
                        code: js,
                    });
                }
            }
        }
        pcur = start + gt + 1;
    }
}

fn maybe_carve_js_or_b64(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.len() >= 12 && parses_nontrivial_js(trimmed) {
        return Some(trimmed.to_owned());
    }
    if trimmed.len() >= 16
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
        && let Some(bytes) = base64_decode_bytes(trimmed)
        && let Ok(decoded) = std::str::from_utf8(&bytes)
        && parses_nontrivial_js(decoded.trim())
    {
        return Some(decoded.trim().to_owned());
    }
    None
}

fn unescape_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some(semi_rel) = input[i..].find(';')
            && semi_rel <= 12
        {
            let entity = &input[i + 1..i + semi_rel];
            let decoded = match entity {
                "quot" => Some('"'),
                "apos" | "#39" | "#x27" => Some('\''),
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                s if let Some(num) = s.strip_prefix('#') => {
                    num.parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                i += semi_rel + 1;
                continue;
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parses_as_js(source: &str) -> bool {
    let analyzed = prism::analyze_file(Path::new("html_inline.js"), source, |unit| {
        !unit.program.body.is_empty()
    });
    !analyzed.fatal_error && analyzed.diagnostics.is_empty() && analyzed.value
}

fn parses_nontrivial_js(source: &str) -> bool {
    let analyzed = prism::analyze_file(Path::new("svg_blob.js"), source, |unit| {
        unit.program.body.iter().any(|st| {
            matches!(
                st,
                oxc_ast::ast::Statement::ExpressionStatement(es)
                    if matches!(
                        es.expression,
                        oxc_ast::ast::Expression::CallExpression(_)
                            | oxc_ast::ast::Expression::AssignmentExpression(_)
                    )
            ) || matches!(
                st,
                oxc_ast::ast::Statement::VariableDeclaration(_)
                    | oxc_ast::ast::Statement::FunctionDeclaration(_)
            )
        })
    });
    !analyzed.fatal_error && analyzed.diagnostics.is_empty() && analyzed.value
}

/// Statically decodes RGB least-significant-bit steganography payloads hidden
/// inside an uncompressed 8-bit RGB/RGBA non-interlaced PNG image.
#[must_use]
pub fn decode_png_lsb(png: &[u8]) -> Option<String> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n'];
    if png.len() < 33 || png.len() > MAX_PNG_BYTES || !png.starts_with(&PNG_SIG) {
        return None;
    }
    let mut pos = 8usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut channels = 0usize;
    let mut idat = Vec::new();
    let mut seen_ihdr = false;

    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let kind = &png[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > png.len() {
            return None;
        }
        let payload = &png[data_start..data_end];
        if kind == b"IHDR" {
            if len != 13 {
                return None;
            }
            width = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
            height = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
            let bit_depth = payload[8];
            let color_type = payload[9];
            let compression = payload[10];
            let filter = payload[11];
            let interlace = payload[12];
            if bit_depth != 8 || compression != 0 || filter != 0 || interlace != 0 {
                return None;
            }
            channels = match color_type {
                2 => 3, // RGB
                6 => 4, // RGBA
                _ => return None,
            };
            if width == 0 || height == 0 || width.saturating_mul(height) > MAX_PNG_PIXELS {
                return None;
            }
            seen_ihdr = true;
        } else if kind == b"IDAT" {
            idat.extend_from_slice(payload);
        } else if kind == b"IEND" {
            break;
        }
        pos = data_end + 4;
    }
    if !seen_ihdr || idat.is_empty() {
        return None;
    }

    let stride = width.checked_mul(channels)?;
    let expected = height.checked_mul(1 + stride)?;
    let raw = inflate_zlib(&idat, expected.saturating_add(1024)).ok()?;
    if raw.len() < expected {
        return None;
    }

    let pixels = unfilter_scanlines(&raw[..expected], height, stride, channels)?;
    let mut bits = Vec::with_capacity(width * height * 3);
    for px in pixels.chunks_exact(channels) {
        bits.push(px[0] & 1);
        bits.push(px[1] & 1);
        bits.push(px[2] & 1);
        if bits.len() >= MAX_LSB_BYTES * 8 {
            break;
        }
    }

    for msb_first in [true, false] {
        let bytes = pack_bits(&bits, msb_first);
        if let Some(js) = extract_js_from_lsb_bytes(&bytes) {
            return Some(js);
        }
    }
    None
}

fn unfilter_scanlines(raw: &[u8], height: usize, stride: usize, bpp: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; height * stride];
    for y in 0..height {
        let row_in = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let filter = row_in[0];
        let src = &row_in[1..];
        let row_offset = y * stride;
        for i in 0..stride {
            let x = src[i];
            let a = if i >= bpp {
                out[row_offset + i - bpp]
            } else {
                0
            };
            let b = if y > 0 { out[(y - 1) * stride + i] } else { 0 };
            let c = if y > 0 && i >= bpp {
                out[(y - 1) * stride + i - bpp]
            } else {
                0
            };
            let recon = match filter {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => x.wrapping_add(paeth(a, b, c)),
                _ => return None,
            };
            out[row_offset + i] = recon;
        }
    }
    Some(out)
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn pack_bits(bits: &[u8], msb_first: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bits.len() / 8);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        if msb_first {
            for &b in chunk {
                byte = (byte << 1) | b;
            }
        } else {
            for (idx, &b) in chunk.iter().enumerate() {
                byte |= b << idx;
            }
        }
        out.push(byte);
    }
    out
}

fn extract_js_from_lsb_bytes(bytes: &[u8]) -> Option<String> {
    // 1. NUL-terminated UTF-8 string
    if let Some(nul) = bytes.iter().position(|&b| b == 0)
        && nul >= 8
        && let Ok(text) = std::str::from_utf8(&bytes[..nul])
    {
        let trimmed = text.trim();
        if !trimmed.is_empty() && parses_nontrivial_js(trimmed) {
            return Some(trimmed.to_owned());
        }
    }
    // 2. 4-byte LE or BE length-prefixed UTF-8 payload
    if bytes.len() >= 12 {
        let le_len = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let be_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        for len in [le_len, be_len] {
            if (8..=bytes.len() - 4).contains(&len)
                && let Ok(text) = std::str::from_utf8(&bytes[4..4 + len])
            {
                let trimmed = text.trim();
                if !trimmed.is_empty() && parses_nontrivial_js(trimmed) {
                    return Some(trimmed.to_owned());
                }
            }
        }
    }
    None
}

/// Scans `code` for inline `data:image/png;base64,...` strings paired with
/// Canvas `getImageData` / `& 1` bit extraction and decodes any hidden JS.
pub(crate) fn extract_canvas_lsb_from_module(
    module_path: &str,
    code: &str,
    options: &crate::Options,
    next_index: &mut usize,
) -> Vec<EmbeddedScript> {
    if !code.contains("data:image/png;base64,")
        || !(code.contains("getImageData") || code.contains("& 1") || code.contains("&1"))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let marker = "data:image/png;base64,";
    while let Some(rel) = code[cursor..].find(marker) {
        let b64_start = cursor + rel + marker.len();
        let b64_end = code[b64_start..]
            .find(['"', '\'', '`', ')', '\n', '\r', ' '])
            .map_or(code.len(), |offset| b64_start + offset);
        let b64 = &code[b64_start..b64_end];
        if let Some(png_bytes) = base64_decode_bytes(b64)
            && let Some(decoded) = decode_png_lsb(&png_bytes)
        {
            let outcome = crate::transform::run_with_profiles(
                &decoded,
                options.fold,
                options.prune,
                options.pretty,
                options.profiles,
            );
            *next_index += 1;
            let idx = *next_index;
            out.push(EmbeddedScript {
                index: idx,
                source_module: module_path.to_owned(),
                encoding: "png-lsb".to_owned(),
                bytes_raw: decoded.len(),
                bytes_recovered: outcome.code.len(),
                path: format!("embedded/script_{idx:03}.js"),
                code: outcome.code,
            });
        }
        cursor = b64_end;
    }
    out
}
