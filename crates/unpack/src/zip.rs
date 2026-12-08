//! Pure-Rust CRX2 / CRX3 header stripper and ZIP archive reader.
//!
//! Unpacks Chrome `.crx`, Firefox `.xpi`, and plain `.zip` browser extension
//! archives with zero external dependencies, delegating DEFLATE decompression
//! and CRC-32 validation to [`crate::inflate`]. Enforces strict path
//! traversal checks and file/total size caps against zip bombs.

use crate::inflate::{crc32, inflate_raw};

const MAX_FILES: usize = 2_048;
const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// One safely extracted entry from a ZIP / CRX / XPI archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZipEntry {
    pub path: String,
    pub data: Vec<u8>,
}

/// Strips a Chrome CRX2 or CRX3 binary header (`Cr24`) if present, returning
/// the underlying ZIP archive bytes. Plain `.xpi`/`.zip` buffers (`PK\x03\x04`)
/// are returned unchanged.
///
/// # Errors
///
/// Returns an error string if the header is truncated, malformed, or an unsupported version.
pub fn strip_crx_header(bytes: &[u8]) -> Result<&[u8], String> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return Ok(bytes);
    }
    if bytes.len() < 12 || &bytes[0..4] != b"Cr24" {
        return Err("archive is neither a ZIP/XPI nor a Chrome CRX2/CRX3 file".to_owned());
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let offset = match version {
        2 => {
            if bytes.len() < 16 {
                return Err("truncated CRX2 header".to_owned());
            }
            let pub_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let sig_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            16usize
                .checked_add(pub_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or("CRX2 header length overflow")?
        }
        3 => {
            let hdr_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            12usize
                .checked_add(hdr_len)
                .ok_or("CRX3 header length overflow")?
        }
        other => return Err(format!("unsupported CRX version {other}")),
    };
    if offset > bytes.len() {
        return Err("CRX header extends past end of file".to_owned());
    }
    Ok(&bytes[offset..])
}

/// Extracts all regular file entries from a ZIP, XPI, or CRX2/CRX3 buffer.
///
/// # Errors
///
/// Returns an error string if the archive is malformed, exceeds size/count limits, or fails CRC-32 checks.
pub fn read_archive(bytes: &[u8]) -> Result<Vec<ZipEntry>, String> {
    let zip = strip_crx_header(bytes)?;
    let eocd_pos = find_eocd(zip).ok_or("ZIP End-of-Central-Directory record not found")?;
    let entry_count = u16::from_le_bytes([zip[eocd_pos + 10], zip[eocd_pos + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        zip[eocd_pos + 12],
        zip[eocd_pos + 13],
        zip[eocd_pos + 14],
        zip[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip[eocd_pos + 16],
        zip[eocd_pos + 17],
        zip[eocd_pos + 18],
        zip[eocd_pos + 19],
    ]) as usize;

    if entry_count > MAX_FILES {
        return Err(format!("archive exceeds {MAX_FILES} entries"));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or("ZIP central directory overflow")?;
    if cd_end > zip.len() {
        return Err("ZIP central directory extends past end of file".to_owned());
    }

    let mut pos = cd_offset;
    let mut entries = Vec::with_capacity(entry_count.min(256));
    let mut total_bytes = 0usize;

    for _ in 0..entry_count {
        if let Some(entry) = read_cd_entry(zip, &mut pos, cd_end, &mut total_bytes)? {
            entries.push(entry);
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn read_cd_entry(
    zip: &[u8],
    pos: &mut usize,
    cd_end: usize,
    total_bytes: &mut usize,
) -> Result<Option<ZipEntry>, String> {
    let cur = *pos;
    if cur + 46 > cd_end || &zip[cur..cur + 4] != b"PK\x01\x02" {
        return Err("invalid ZIP central directory entry".to_owned());
    }
    let method = u16::from_le_bytes([zip[cur + 10], zip[cur + 11]]);
    let expected_crc =
        u32::from_le_bytes([zip[cur + 16], zip[cur + 17], zip[cur + 18], zip[cur + 19]]);
    let comp_size =
        u32::from_le_bytes([zip[cur + 20], zip[cur + 21], zip[cur + 22], zip[cur + 23]]) as usize;
    let uncomp_size =
        u32::from_le_bytes([zip[cur + 24], zip[cur + 25], zip[cur + 26], zip[cur + 27]]) as usize;
    let name_len = u16::from_le_bytes([zip[cur + 28], zip[cur + 29]]) as usize;
    let extra_len = u16::from_le_bytes([zip[cur + 30], zip[cur + 31]]) as usize;
    let comment_len = u16::from_le_bytes([zip[cur + 32], zip[cur + 33]]) as usize;
    let local_offset =
        u32::from_le_bytes([zip[cur + 42], zip[cur + 43], zip[cur + 44], zip[cur + 45]]) as usize;

    let name_start = cur + 46;
    let name_end = name_start + name_len;
    let next_pos = name_end + extra_len + comment_len;
    if next_pos > cd_end {
        return Err("truncated ZIP central directory entry".to_owned());
    }
    let raw_name = std::str::from_utf8(&zip[name_start..name_end])
        .map_err(|_| "archive entry path is not valid UTF-8")?;
    *pos = next_pos;

    if raw_name.ends_with('/') {
        return Ok(None);
    }
    let safe_path = sanitize_archive_path(raw_name)?;
    if uncomp_size > MAX_FILE_BYTES {
        return Err(format!(
            "archive entry {safe_path:?} exceeds {MAX_FILE_BYTES} bytes"
        ));
    }
    *total_bytes = total_bytes.saturating_add(uncomp_size);
    if *total_bytes > MAX_TOTAL_BYTES {
        return Err(format!(
            "archive total size exceeds {MAX_TOTAL_BYTES} bytes"
        ));
    }
    if local_offset + 30 > zip.len() || &zip[local_offset..local_offset + 4] != b"PK\x03\x04" {
        return Err(format!("invalid ZIP local header for {safe_path:?}"));
    }
    let lf_name_len = u16::from_le_bytes([zip[local_offset + 26], zip[local_offset + 27]]) as usize;
    let lf_extra_len =
        u16::from_le_bytes([zip[local_offset + 28], zip[local_offset + 29]]) as usize;
    let data_start = local_offset + 30 + lf_name_len + lf_extra_len;
    let data_end = data_start
        .checked_add(comp_size)
        .ok_or("ZIP compressed data overflow")?;
    if data_end > zip.len() {
        return Err(format!("truncated ZIP entry data for {safe_path:?}"));
    }
    let compressed = &zip[data_start..data_end];
    let data = match method {
        0 => compressed.to_vec(),
        8 => inflate_raw(compressed, MAX_FILE_BYTES)
            .map_err(|e| format!("failed to inflate {safe_path:?}: {e}"))?,
        other => {
            return Err(format!(
                "unsupported ZIP compression method {other} for {safe_path:?}"
            ));
        }
    };
    if crc32(&data) != expected_crc {
        return Err(format!("ZIP CRC-32 mismatch for {safe_path:?}"));
    }
    Ok(Some(ZipEntry {
        path: safe_path,
        data,
    }))
}

fn find_eocd(zip: &[u8]) -> Option<usize> {
    if zip.len() < 22 {
        return None;
    }
    let min_start = zip.len().saturating_sub(22 + 65_535);
    for i in (min_start..=zip.len() - 22).rev() {
        if &zip[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([zip[i + 20], zip[i + 21]]) as usize;
            if i + 22 + comment_len == zip.len() {
                return Some(i);
            }
        }
    }
    None
}

fn sanitize_archive_path(raw: &str) -> Result<String, String> {
    if raw.contains('\0') {
        return Err("archive entry path contains NUL byte".to_owned());
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/')
        || (normalized.len() >= 2
            && normalized.as_bytes()[0].is_ascii_alphabetic()
            && normalized.as_bytes()[1] == b':')
    {
        return Err(format!("archive entry path must be relative: {raw:?}"));
    }
    let mut parts = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => return Err(format!("archive entry path escapes root: {raw:?}")),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(format!("archive entry path is empty: {raw:?}"));
    }
    Ok(parts.join("/"))
}
