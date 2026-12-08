//! Pure-Rust macOS `.DS_Store` (`Bud1`) filename extractor.
//!
//! Recovers unique filenames embedded inside exposed `/.DS_Store` B-tree records.

use std::collections::BTreeSet;

use crate::error::{Result, UnpackError};

const KNOWN_TAGS: &[[u8; 4]] = &[
    *b"Iloc", *b"bwsp", *b"cmmt", *b"dilc", *b"dscl", *b"extn", *b"fwi0", *b"fwsw", *b"fwvh",
    *b"icgo", *b"icsp", *b"icvo", *b"icvp", *b"icvt", *b"info", *b"logS", *b"lg1S", *b"lssp",
    *b"lsvC", *b"lsvP", *b"lsvo", *b"lsvp", *b"lsvt", *b"moDD", *b"modD", *b"ph1S", *b"phyS",
    *b"pict", *b"ptbL", *b"ptbN", *b"vSrn", *b"vstl",
];

/// Extracts sorted candidate filenames from a macOS `.DS_Store` binary buffer.
///
/// # Errors
///
/// Returns [`UnpackError::Format`] if the buffer lacks the `Bud1` signature.
pub fn parse_ds_store_filenames(bytes: &[u8]) -> Result<Vec<String>> {
    if bytes.len() < 36 || &bytes[4..8] != b"Bud1" {
        return Err(UnpackError::Format(
            "not a valid macOS .DS_Store (missing Bud1 header)".into(),
        ));
    }
    let mut names = BTreeSet::new();
    let mut i = 36usize;
    while i + 10 < bytes.len() {
        let char_len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        if (1..=128).contains(&char_len) {
            let byte_len = (char_len as usize) * 2;
            let tag_pos = i + 4 + byte_len;
            if tag_pos + 4 <= bytes.len() {
                let tag = &bytes[tag_pos..tag_pos + 4];
                if KNOWN_TAGS.iter().any(|t| t.as_slice() == tag)
                    && let Some(decoded) = decode_utf16be_filename(&bytes[i + 4..tag_pos])
                {
                    names.insert(decoded);
                    i = tag_pos + 4;
                    continue;
                }
            }
        }
        i += 1;
    }
    Ok(names.into_iter().collect())
}

fn decode_utf16be_filename(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        units.push(u16::from_be_bytes([pair[0], pair[1]]));
    }
    let text = String::from_utf16(&units).ok()?;
    if text.is_empty()
        || text == "."
        || text == ".."
        || text
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return None;
    }
    Some(text)
}
