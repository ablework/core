//! 100% offline credential & token blast-radius decoders (zero network calls).

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Structured offline intelligence decoded directly from a secret or token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedBlastRadius {
    pub summary: String,
    pub metadata: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Decodes the 12-digit AWS Account ID embedded in an `AKIA*` / `ASIA*` / `AIDA*` key ID
/// completely offline via RFC 4648 base32 bit extraction.
#[must_use]
pub fn decode_aws_account_id(access_key_id: &str) -> Option<String> {
    let trimmed = access_key_id.trim();
    if trimmed.len() != 20
        || !(trimmed.starts_with("AKIA")
            || trimmed.starts_with("ASIA")
            || trimmed.starts_with("AIDA")
            || trimmed.starts_with("AROA"))
    {
        return None;
    }
    let body = &trimmed[4..12]; // 8 base32 chars -> 40 bits (5 bytes)
    let decoded = decode_base32_rfc4648(body)?;
    if decoded.len() < 5 {
        return None;
    }
    let mut big = [0u8; 8];
    big[3..8].copy_from_slice(&decoded[..5]);
    let raw = u64::from_be_bytes(big);
    let mask = 0x7F_FFFF_FF80_u64;
    let account = (raw & mask) >> 7;
    Some(format!("{account:012}"))
}

/// Decodes a JWT (`header.payload.sig`) offline to extract `alg`, `kid`, `iss`, `sub`, `aud`,
/// `exp`, `role`/`scope`, and flag dangerous patterns (`alg: none`, `jku`/`jwk`).
#[must_use]
pub fn decode_jwt_offline(token: &str) -> Option<DecodedBlastRadius> {
    let mut parts = token.trim().split('.');
    let h_raw = parts.next()?;
    let p_raw = parts.next()?;
    let sig_raw = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let h_bytes = URL_SAFE_NO_PAD.decode(h_raw).ok()?;
    let p_bytes = URL_SAFE_NO_PAD.decode(p_raw).ok()?;
    let header: Value = serde_json::from_slice(&h_bytes).ok()?;
    let payload: Value = serde_json::from_slice(&p_bytes).ok()?;

    let mut out = DecodedBlastRadius::default();
    if let Some(alg) = header.get("alg").and_then(Value::as_str) {
        out.metadata.insert("alg".into(), alg.to_owned());
        if alg.eq_ignore_ascii_case("none") || sig_raw.is_empty() {
            out.warnings
                .push("JWT uses alg=none or empty signature".into());
        }
    }
    for hdr_key in ["kid", "jku", "x5u"] {
        if let Some(v) = header.get(hdr_key).and_then(Value::as_str) {
            out.metadata.insert(hdr_key.into(), v.to_owned());
            if matches!(hdr_key, "jku" | "x5u") {
                out.warnings
                    .push(format!("JWT embeds external key URL header `{hdr_key}`"));
            }
        }
    }
    if header.get("jwk").is_some() {
        out.warnings.push("JWT embeds inline `jwk` key".into());
    }
    for claim in ["iss", "sub", "aud", "role", "scope", "email"] {
        if let Some(v) = payload.get(claim) {
            let rendered = v.as_str().map_or_else(|| v.to_string(), str::to_owned);
            out.metadata.insert(claim.into(), rendered);
        }
    }
    if let Some(exp) = payload.get("exp").and_then(Value::as_i64) {
        out.metadata.insert("exp".into(), exp.to_string());
    } else {
        out.warnings
            .push("JWT missing `exp` expiration claim".into());
    }
    out.summary = format!(
        "JWT alg={} iss={}",
        out.metadata.get("alg").map_or("?", String::as_str),
        out.metadata.get("iss").map_or("?", String::as_str)
    );
    Some(out)
}

/// Decodes an Azure Storage SAS query string (`sv=...&sp=...&se=...&sig=...`) offline.
#[must_use]
pub fn decode_azure_sas(raw: &str) -> Option<DecodedBlastRadius> {
    let query = raw.split_once('?').map_or(raw, |(_, q)| q);
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_ascii_lowercase(), v.to_owned());
        }
    }
    if !map.contains_key("sig") || !map.contains_key("sv") {
        return None;
    }
    let mut out = DecodedBlastRadius::default();
    if let Some(sp) = map.get("sp") {
        out.metadata.insert("permissions".into(), sp.clone());
        if sp.contains('w') || sp.contains('d') || sp.contains('l') {
            out.warnings
                .push(format!("Azure SAS grants broad permissions: {sp}"));
        }
    }
    if let Some(se) = map.get("se") {
        out.metadata.insert("expires".into(), se.clone());
    }
    if let Some(sr) = map.get("sr") {
        out.metadata.insert("resource".into(), sr.clone());
    }
    out.summary = format!(
        "Azure SAS perms={} expires={}",
        out.metadata.get("permissions").map_or("?", String::as_str),
        out.metadata.get("expires").map_or("?", String::as_str)
    );
    Some(out)
}

/// Classifies a PEM private key block offline.
#[must_use]
pub fn decode_pem_private_key(pem: &str) -> Option<DecodedBlastRadius> {
    let first = pem.lines().next()?.trim();
    if !first.starts_with("-----BEGIN ") || !first.contains("PRIVATE KEY") {
        return None;
    }
    let encrypted = pem.contains("ENCRYPTED");
    let mut out = DecodedBlastRadius {
        summary: format!("{} (encrypted={encrypted})", first.trim_matches('-').trim()),
        metadata: BTreeMap::from([("encrypted".into(), encrypted.to_string())]),
        warnings: Vec::new(),
    };
    if !encrypted {
        out.warnings
            .push("Unencrypted private key material exposed".into());
    }
    let b64: String = pem
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .map(str::trim)
        .collect();
    if let Ok(der) = STANDARD.decode(b64) {
        out.metadata
            .insert("der_bytes".into(), der.len().to_string());
    }
    Some(out)
}

fn decode_base32_rfc4648(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            let byte = u8::try_from((buffer >> bits) & 0xFF).ok()?;
            out.push(byte);
        }
    }
    Some(out)
}
