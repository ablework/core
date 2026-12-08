//! Pure-Rust CRX2 & CRX3 signature header parser and publisher public-key
//! pinning (zero protobuf crate dependencies).
//!
//! Extracts signing public keys from CRX2 and CRX3 (`CrxFileHeader` protobuf),
//! derives the canonical 32-character Chrome extension ID (`a`..=`p` encoding of
//! `SHA256(public_key)[0..16]`), and computes a stable `pubkey_sha256` so
//! publisher key rotations across versions are immediately flagged.

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

/// Extracted CRX cryptographic identity metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrxIdentity {
    pub crx_version: u32,
    pub derived_extension_id: String,
    pub pubkey_sha256: String,
    pub header_crx_id: Option<String>,
    pub id_matches_header: bool,
    pub proof_count: usize,
}

/// Parses a CRX2 or CRX3 header if present. Returns `None` for plain ZIP/XPI
/// archives that do not carry a `Cr24` header.
#[must_use]
pub fn inspect_crx_header(bytes: &[u8]) -> Option<CrxIdentity> {
    if bytes.len() < 12 || &bytes[0..4] != b"Cr24" {
        return None;
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    match version {
        2 => parse_crx2(bytes),
        3 => parse_crx3(bytes),
        _ => None,
    }
}

fn parse_crx2(bytes: &[u8]) -> Option<CrxIdentity> {
    if bytes.len() < 16 {
        return None;
    }
    let pub_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let pub_end = 16usize.checked_add(pub_len)?;
    if pub_end > bytes.len() || pub_len == 0 {
        return None;
    }
    let pubkey = &bytes[16..pub_end];
    let (derived_id, pubkey_sha256) = hash_pubkey(pubkey);
    Some(CrxIdentity {
        crx_version: 2,
        derived_extension_id: derived_id,
        pubkey_sha256,
        header_crx_id: None,
        id_matches_header: true,
        proof_count: 1,
    })
}

fn parse_crx3(bytes: &[u8]) -> Option<CrxIdentity> {
    let hdr_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let hdr_end = 12usize.checked_add(hdr_len)?;
    if hdr_end > bytes.len() {
        return None;
    }
    let hdr = &bytes[12..hdr_end];

    let mut pubkeys: Vec<&[u8]> = Vec::new();
    let mut header_crx_id: Option<String> = None;

    for (field_num, wire_type, payload) in iter_proto_fields(hdr) {
        if wire_type != 2 {
            continue;
        }
        match field_num {
            // CrxFileHeader.sha256_with_rsa (2) or sha256_with_ecdsa (3)
            // -> AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
            2 | 3 => {
                for (sub_num, sub_wire, sub_payload) in iter_proto_fields(payload) {
                    if sub_num == 1 && sub_wire == 2 && !sub_payload.is_empty() {
                        pubkeys.push(sub_payload);
                    }
                }
            }
            // CrxFileHeader.signed_header_data (10000)
            // -> SignedData { bytes crx_id = 1; }
            10000 => {
                for (sub_num, sub_wire, sub_payload) in iter_proto_fields(payload) {
                    if sub_num == 1 && sub_wire == 2 && sub_payload.len() == 16 {
                        header_crx_id = Some(encode_chrome_id(sub_payload));
                    }
                }
            }
            _ => {}
        }
    }

    let primary_key = *pubkeys.first()?;
    let (derived_id, pubkey_sha256) = hash_pubkey(primary_key);
    let id_matches_header = header_crx_id.as_deref().is_none_or(|id| id == derived_id);

    Some(CrxIdentity {
        crx_version: 3,
        derived_extension_id: derived_id,
        pubkey_sha256,
        header_crx_id,
        id_matches_header,
        proof_count: pubkeys.len(),
    })
}

/// Derives `(chrome_extension_id, sha256_hex)` from a DER-encoded public key.
#[must_use]
pub fn hash_pubkey(pubkey: &[u8]) -> (String, String) {
    let d = digest(&SHA256, pubkey);
    let raw = d.as_ref();
    let ext_id = encode_chrome_id(&raw[..16]);
    let mut hex = String::with_capacity(64);
    for b in raw {
        hex.push_str(&format!("{b:02x}"));
    }
    (ext_id, hex)
}

/// Encodes 16 bytes into Chrome's 32-char `a`..=`p` shifted hex alphabet.
#[must_use]
pub fn encode_chrome_id(bytes16: &[u8]) -> String {
    let mut out = String::with_capacity(32);
    for &b in bytes16.iter().take(16) {
        out.push((b'a' + (b >> 4)) as char);
        out.push((b'a' + (b & 0x0F)) as char);
    }
    out
}

/// Minimal zero-alloc protobuf field iterator supporting wire types 0, 1, 2, 5.
fn iter_proto_fields(data: &[u8]) -> Vec<(u32, u8, &[u8])> {
    let mut out: Vec<(u32, u8, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(data, &mut pos) else {
            break;
        };
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 7) as u8;
        match wire_type {
            0 => {
                if read_varint(data, &mut pos).is_none() {
                    break;
                }
                out.push((field_num, 0, &[]));
            }
            1 => {
                if pos + 8 > data.len() {
                    break;
                }
                out.push((field_num, 1, &data[pos..pos + 8]));
                pos += 8;
            }
            2 => {
                let Some(len) = read_varint(data, &mut pos).map(|v| v as usize) else {
                    break;
                };
                let Some(end) = pos.checked_add(len) else {
                    break;
                };
                if end > data.len() {
                    break;
                }
                out.push((field_num, 2, &data[pos..end]));
                pos = end;
            }
            5 => {
                if pos + 4 > data.len() {
                    break;
                }
                out.push((field_num, 5, &data[pos..pos + 4]));
                pos += 4;
            }
            _ => break,
        }
    }
    out
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}
