//! Deterministic URL → virtual path mapping for collected sources.

use crate::digest::Digest;
use crate::error::{Result, VaultError};
use crate::path::{MAX_SEGMENT_BYTES, VPath};

/// Root of all collected sources inside a sandbox.
pub(crate) const SOURCES: &str = "sources";

/// Maps a resource URL to `sources/<scheme>/<host>/<path>`.
///
/// - Scheme and host are lowercased; user info and fragments are dropped; a
///   port becomes `host_port`.
/// - `.` segments are dropped and `..` pops a segment but never climbs above
///   the host.
/// - A query string is folded into the file name as a short hash before the
///   extension (`app.js?v=2` → `app.q-<hash>.js`), so variants stay distinct.
/// - An empty path or a trailing `/` maps to `index`.
/// - Characters a filesystem may reject are replaced with `_`.
///
/// # Errors
///
/// Returns [`VaultError::InvalidUrl`] for inputs without `scheme://host`, and
/// [`VaultError::InvalidPath`] when the mapped path is still too long.
pub fn source_path(url: &str) -> Result<VPath> {
    let invalid = |reason| VaultError::InvalidUrl {
        url: url.to_owned(),
        reason,
    };
    let trimmed = url.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| invalid("missing scheme"))?;
    if !is_scheme(scheme) {
        return Err(invalid("bad scheme"));
    }
    let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
    let (rest, query) = match rest.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (rest, None),
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host.is_empty() {
        return Err(invalid("missing host"));
    }

    let mut segments: Vec<String> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(sanitize(other)),
        }
    }
    if segments.is_empty() || path.ends_with('/') {
        segments.push("index".to_owned());
    }
    if let Some(query) = query.filter(|query| !query.is_empty())
        && let Some(last) = segments.last_mut()
    {
        let tag = format!("q-{}", Digest::of(query.as_bytes()).short());
        *last = match last.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() => format!("{stem}.{tag}.{ext}"),
            _ => format!("{last}.{tag}"),
        };
    }

    let mut out = format!(
        "{SOURCES}/{}/{}",
        scheme.to_ascii_lowercase(),
        sanitize(&host.to_ascii_lowercase())
    );
    for segment in segments {
        out.push('/');
        out.push_str(&shorten(segment));
    }
    VPath::new(out)
}

fn is_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|ch| ch.is_ascii_alphabetic())
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '-' | '.'))
}

/// Replaces characters a virtual path or filesystem may reject.
fn sanitize(segment: &str) -> String {
    let mapped: String = segment
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\\' | ':' | '*' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    match mapped.as_str() {
        "." | ".." => mapped.replace('.', "_"),
        _ => mapped,
    }
}

/// Keeps over-long segments unique by replacing their tail with a hash.
fn shorten(segment: String) -> String {
    if segment.len() <= MAX_SEGMENT_BYTES {
        return segment;
    }
    let mut cut = 200;
    while !segment.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}~{}",
        &segment[..cut],
        Digest::of(segment.as_bytes()).short()
    )
}
