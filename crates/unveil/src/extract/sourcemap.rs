//! Source-map ingestion.
//!
//! A source map is the highest-confidence reconstruction input available for a
//! bundled artifact. It may carry the original paths (`sources`), the original
//! identifiers (`names`), and sometimes the complete pre-bundle text
//! (`sourcesContent`).
//!
//! This module only ingests and validates the map. It does not trust it:
//! absolute filesystem paths, drive prefixes, parent traversal, NUL bytes, and
//! oversized payloads are rejected before any caller uses the data. Virtual
//! schemes produced by bundlers (`webpack://`, `metro://`, `ng://`, `vite://`,
//! `file://`, `http://`, `https://`) are kept verbatim but counted separately,
//! because they are provenance, not local paths.
//!
//! Indexed source maps (`sections`) are flattened in order, recursively, with a
//! depth limit. The output is deterministic: first occurrence wins, ordering is
//! preserved, and JSON is pretty-printed with a trailing newline.

use serde::Serialize;

/// Version of the report shape written by this module.
pub const SCHEMA: u32 = 1;

/// Maximum entries accepted in one array.
const MAX_ENTRIES: usize = 100_000;

/// Maximum total bytes accepted from `sourcesContent`.
const MAX_CONTENT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum recursive `sections` depth.
const MAX_DEPTH: usize = 8;

/// Maximum decoded VLQ mapping segments accepted from one source map.
const MAX_SEGMENTS: usize = 2_000_000;

/// One decoded Source Map v3 VLQ mapping segment (0-based lines & columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingSegment {
    pub gen_line: u32,
    pub gen_col: u32,
    pub source_idx: Option<u32>,
    pub orig_line: u32,
    pub orig_col: u32,
    pub name_idx: Option<u32>,
}

/// Resolved original location returned by [`SourceMapInfo::lookup`].
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedMapping<'a> {
    pub source: &'a str,
    pub orig_line: u32,
    pub orig_col: u32,
    pub name: Option<&'a str>,
}

/// A validated summary of one source map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SourceMapInfo {
    pub schema: u32,
    /// `file` field, when present.
    pub file: Option<String>,
    /// `sourceRoot` field, when present.
    pub source_root: Option<String>,
    /// Original source paths, deduplicated in first-seen order.
    pub sources: Vec<String>,
    /// Original identifier names, deduplicated in first-seen order.
    pub names: Vec<String>,
    /// Number of non-empty `sourcesContent` entries.
    pub sources_content: usize,
    /// `true` when the map used `sections` instead of a flat mapping.
    pub indexed: bool,
    /// Number of sources using a virtual or remote scheme.
    pub virtual_sources: usize,
    /// Number of decoded Base64-VLQ mapping segments.
    #[serde(skip_serializing_if = "is_zero")]
    pub decoded_mappings: usize,
    /// Sorted VLQ segments for `O(log N)` `(line, col)` original-name lookup.
    #[serde(skip)]
    segments: Vec<MappingSegment>,
    /// Per-section raw source table used to resolve segment `source_idx`.
    #[serde(skip)]
    raw_sources: Vec<String>,
    /// Per-section raw name table used to resolve segment `name_idx`.
    #[serde(skip)]
    raw_names: Vec<String>,
}

const fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl SourceMapInfo {
    /// Serializes the summary as pretty JSON with a trailing newline.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }

    /// Returns true when the map carries at least one original body.
    #[cfg(test)]
    #[must_use]
    pub const fn has_embedded_source(&self) -> bool {
        self.sources_content > 0
    }

    /// Looks up the nearest preceding decoded VLQ mapping on `(gen_line, gen_col)`
    /// (both 0-based) in `O(log N)` time.
    #[cfg(test)]
    #[must_use]
    pub fn lookup(&self, gen_line: u32, gen_col: u32) -> Option<ResolvedMapping<'_>> {
        let pos = self
            .segments
            .partition_point(|seg| (seg.gen_line, seg.gen_col) <= (gen_line, gen_col));
        if pos == 0 {
            return None;
        }
        let seg = self.segments[pos - 1];
        if seg.gen_line != gen_line {
            return None;
        }
        let source_idx = seg.source_idx? as usize;
        let source = self.raw_sources.get(source_idx)?.as_str();
        let name = seg
            .name_idx
            .and_then(|idx| self.raw_names.get(idx as usize).map(String::as_str));
        Some(ResolvedMapping {
            source,
            orig_line: seg.orig_line,
            orig_col: seg.orig_col,
            name,
        })
    }

    /// Looks up the original identifier name at `(gen_line, gen_col)` (0-based).
    #[must_use]
    pub fn lookup_name(&self, gen_line: u32, gen_col: u32) -> Option<&str> {
        let pos = self
            .segments
            .partition_point(|seg| (seg.gen_line, seg.gen_col) <= (gen_line, gen_col));
        if pos == 0 {
            return None;
        }
        let seg = self.segments[pos - 1];
        if seg.gen_line != gen_line || seg.gen_col != gen_col {
            return None;
        }
        let name = self.raw_names.get(seg.name_idx? as usize)?.as_str();
        if name.is_empty() { None } else { Some(name) }
    }
}

/// Extracts and parses an inline `//# sourceMappingURL=data:application/json;base64,...`
/// (or `//@ sourceMappingURL=...`) comment from the tail of a JavaScript source.
#[must_use]
pub fn extract_inline_data_uri(source: &str) -> Option<SourceMapInfo> {
    let tail_start = source.len().saturating_sub(MAX_CONTENT_BYTES);
    let tail = &source[source.ceil_char_boundary(tail_start)..];
    let marker = tail
        .rfind("//# sourceMappingURL=")
        .or_else(|| tail.rfind("//@ sourceMappingURL="))?;
    let line = tail[marker + "//# sourceMappingURL=".len()..]
        .lines()
        .next()?
        .trim();
    let rest = line.strip_prefix("data:application/json")?;
    let (meta, body) = rest.split_once(',')?;
    let json = if meta.to_ascii_lowercase().contains(";base64") {
        let bytes = crate::util::base64_decode_bytes(body)?;
        String::from_utf8(bytes).ok()?
    } else {
        percent_decode_json(body)?
    };
    parse(&json).ok()
}

fn percent_decode_json(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Precomputed UTF-8 byte offsets of each 0-based line start in a source file.
#[must_use]
pub(crate) fn compute_line_starts(source: &str) -> Vec<u32> {
    let mut starts = vec![0u32];
    for (idx, b) in source.bytes().enumerate() {
        if b == b'\n'
            && let Ok(next) = u32::try_from(idx + 1)
        {
            starts.push(next);
        }
    }
    starts
}

/// Converts a byte offset in `source` into 0-based `(line, utf16_col)` coordinates
/// matching ECMA-426 Source Map v3 column semantics.
#[must_use]
pub(crate) fn byte_offset_to_line_col(
    source: &str,
    line_starts: &[u32],
    offset: u32,
) -> (u32, u32) {
    let line_idx = line_starts
        .partition_point(|&s| s <= offset)
        .saturating_sub(1);
    let line_start = line_starts[line_idx] as usize;
    let clamped = (offset as usize).min(source.len());
    let col = source
        .get(line_start..clamped)
        .map_or(0, |prefix| prefix.encode_utf16().count()) as u32;
    (line_idx as u32, col)
}

/// Parses and validates source-map JSON.
///
/// Errors are plain strings because every failure is user-facing: a malformed
/// map must produce a clear refusal, never a partial application.
pub fn parse(json: &str) -> Result<SourceMapInfo, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|error| format!("invalid JSON: {error}"))?;
    let mut info = SourceMapInfo {
        schema: SCHEMA,
        ..SourceMapInfo::default()
    };
    let mut content_bytes = 0usize;
    absorb(&value, &mut info, &mut content_bytes, 0, 0, 0)?;
    info.segments.sort_by_key(|s| (s.gen_line, s.gen_col));
    info.decoded_mappings = info.segments.len();
    Ok(info)
}

fn absorb(
    value: &serde_json::Value,
    info: &mut SourceMapInfo,
    content_bytes: &mut usize,
    depth: usize,
    line_offset: u32,
    col_offset: u32,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("source map sections are nested too deeply".to_owned());
    }
    let object = value
        .as_object()
        .ok_or("source map must be a JSON object")?;

    if let Some(sections) = object.get("sections") {
        let sections = sections.as_array().ok_or("`sections` must be an array")?;
        if sections.len() > MAX_ENTRIES {
            return Err(format!("`sections` exceeds {MAX_ENTRIES} entries"));
        }
        info.indexed = true;
        for section in sections {
            let section = section
                .as_object()
                .ok_or("each section must be an object")?;
            let sec_line = section
                .get("offset")
                .and_then(|o| o.get("line"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let sec_col = section
                .get("offset")
                .and_then(|o| o.get("column"))
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0);
            let map = section.get("map").ok_or("each section needs a `map`")?;
            absorb(
                map,
                info,
                content_bytes,
                depth + 1,
                line_offset.saturating_add(sec_line),
                if sec_line == 0 {
                    col_offset.saturating_add(sec_col)
                } else {
                    sec_col
                },
            )?;
        }
        return Ok(());
    }

    let version = object.get("version").and_then(serde_json::Value::as_u64);
    if version != Some(3) {
        return Err("source map `version` must be 3".to_owned());
    }

    if let Some(file) = object.get("file") {
        info.file = Some(
            file.as_str()
                .ok_or("`file` must be a string")?
                .trim()
                .to_owned(),
        );
    }
    if let Some(root) = object.get("sourceRoot") {
        info.source_root = Some(
            root.as_str()
                .ok_or("`sourceRoot` must be a string")?
                .trim()
                .to_owned(),
        );
    }

    let source_base = u32::try_from(info.raw_sources.len()).unwrap_or(u32::MAX);
    let sources = object
        .get("sources")
        .ok_or("source map is missing `sources`")?
        .as_array()
        .ok_or("`sources` must be an array")?;
    if sources.len() > MAX_ENTRIES {
        return Err(format!("`sources` exceeds {MAX_ENTRIES} entries"));
    }
    let mut seen_sources: std::collections::HashSet<String> =
        info.sources.iter().cloned().collect();
    for source in sources {
        let raw = source.as_str().ok_or("every source must be a string")?;
        let (normalized, is_virtual) = normalize_source(raw)?;
        info.raw_sources.push(normalized.clone());
        if seen_sources.insert(normalized.clone()) {
            info.sources.push(normalized);
            if is_virtual {
                info.virtual_sources += 1;
            }
        }
    }

    let name_base = u32::try_from(info.raw_names.len()).unwrap_or(u32::MAX);
    if let Some(names) = object.get("names") {
        let names = names.as_array().ok_or("`names` must be an array")?;
        if names.len() > MAX_ENTRIES {
            return Err(format!("`names` exceeds {MAX_ENTRIES} entries"));
        }
        let mut seen_names: std::collections::HashSet<String> =
            info.names.iter().cloned().collect();
        for name in names {
            let name = name.as_str().ok_or("every name must be a string")?;
            let name = name.trim();
            if name.len() > 4096 {
                return Err("an identifier name is unreasonably long".to_owned());
            }
            if name.is_empty() || name.contains('\0') {
                info.raw_names.push(String::new());
                continue;
            }
            info.raw_names.push(name.to_owned());
            if seen_names.insert(name.to_owned()) {
                info.names.push(name.to_owned());
            }
        }
    }

    if let Some(contents) = object.get("sourcesContent") {
        let contents = contents
            .as_array()
            .ok_or("`sourcesContent` must be an array")?;
        if contents.len() > MAX_ENTRIES {
            return Err(format!("`sourcesContent` exceeds {MAX_ENTRIES} entries"));
        }
        for content in contents {
            let Some(content) = content.as_str() else {
                continue;
            };
            *content_bytes = content_bytes.saturating_add(content.len());
            if *content_bytes > MAX_CONTENT_BYTES {
                return Err("`sourcesContent` exceeds the size limit".to_owned());
            }
            if !content.is_empty() {
                info.sources_content += 1;
            }
        }
    }

    if let Some(mappings_val) = object.get("mappings") {
        let mappings = mappings_val.as_str().ok_or("`mappings` must be a string")?;
        decode_vlq_mappings(
            mappings,
            line_offset,
            col_offset,
            source_base,
            name_base,
            &mut info.segments,
        )?;
    }

    Ok(())
}

/// Decodes Source Map v3 Base64-VLQ `mappings` into [`MappingSegment`] entries.
fn decode_vlq_mappings(
    mappings: &str,
    line_offset: u32,
    col_offset: u32,
    source_base: u32,
    name_base: u32,
    out: &mut Vec<MappingSegment>,
) -> Result<(), String> {
    let bytes = mappings.as_bytes();
    let mut pos = 0usize;
    let mut gen_line: u32 = line_offset;
    let mut gen_col: i64 = i64::from(col_offset);
    let mut src_idx: i64 = 0;
    let mut orig_line: i64 = 0;
    let mut orig_col: i64 = 0;
    let mut name_idx: i64 = 0;

    while pos < bytes.len() {
        match bytes[pos] {
            b';' => {
                gen_line = gen_line.saturating_add(1);
                gen_col = 0;
                pos += 1;
            }
            b',' => {
                pos += 1;
            }
            _ => {
                if out.len() >= MAX_SEGMENTS {
                    return Err(format!("`mappings` exceeds {MAX_SEGMENTS} segments"));
                }
                let mut fields = [0i64; 5];
                let mut count = 0usize;
                while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b';' {
                    if count >= 5 {
                        return Err("invalid VLQ segment: more than 5 fields".to_owned());
                    }
                    fields[count] = decode_vlq_int(bytes, &mut pos)?;
                    count += 1;
                }
                if count == 0 {
                    continue;
                }
                gen_col += fields[0];
                let mut seg = MappingSegment {
                    gen_line,
                    gen_col: u32::try_from(gen_col.max(0)).unwrap_or(u32::MAX),
                    source_idx: None,
                    orig_line: 0,
                    orig_col: 0,
                    name_idx: None,
                };
                if count >= 4 {
                    src_idx += fields[1];
                    orig_line += fields[2];
                    orig_col += fields[3];
                    seg.source_idx = u32::try_from(src_idx)
                        .ok()
                        .map(|i| i.saturating_add(source_base));
                    seg.orig_line = u32::try_from(orig_line.max(0)).unwrap_or(u32::MAX);
                    seg.orig_col = u32::try_from(orig_col.max(0)).unwrap_or(u32::MAX);
                }
                if count == 5 {
                    name_idx += fields[4];
                    seg.name_idx = u32::try_from(name_idx)
                        .ok()
                        .map(|i| i.saturating_add(name_base));
                }
                out.push(seg);
            }
        }
    }
    Ok(())
}

fn decode_vlq_int(bytes: &[u8], pos: &mut usize) -> Result<i64, String> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= bytes.len() {
            return Err("truncated VLQ integer".to_owned());
        }
        let digit = base64_vlq_digit(bytes[*pos])
            .ok_or_else(|| format!("invalid Base64-VLQ byte 0x{:02x}", bytes[*pos]))?;
        *pos += 1;
        let cont = (digit & 32) != 0;
        let chunk = u64::from(digit & 31);
        if shift >= 60 {
            return Err("VLQ integer overflow".to_owned());
        }
        result |= chunk << shift;
        shift += 5;
        if !cont {
            break;
        }
    }
    let negative = (result & 1) != 0;
    let magnitude = (result >> 1) as i64;
    Ok(if negative { -magnitude } else { magnitude })
}

const fn base64_vlq_digit(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Normalizes a source path and reports whether it uses a virtual scheme.
fn normalize_source(raw: &str) -> Result<(String, bool), String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("a source path must not be empty".to_owned());
    }
    if value.contains('\0') {
        return Err("a source path must not contain NUL".to_owned());
    }
    if value.len() > 4096 {
        return Err("a source path is unreasonably long".to_owned());
    }

    for scheme in [
        "webpack://",
        "metro://",
        "ng://",
        "vite://",
        "file://",
        "http://",
        "https://",
    ] {
        if value.starts_with(scheme) {
            return Ok((value.to_owned(), true));
        }
    }

    let normalized = value.replace('\\', "/");
    if normalized.starts_with('/') || has_drive_prefix(&normalized) {
        return Err(format!("source path must be relative: {value:?}"));
    }
    let mut parts = Vec::new();
    for component in normalized.split('/') {
        match component {
            "" | "." => {}
            ".." => return Err(format!("source path escapes its root: {value:?}")),
            component => parts.push(component),
        }
    }
    if parts.is_empty() {
        return Err(format!(
            "source path is empty after normalization: {value:?}"
        ));
    }
    Ok((parts.join("/"), false))
}

fn has_drive_prefix(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}
