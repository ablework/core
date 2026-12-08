use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::model::VulnClass;
use crate::orchestrator::{ScanOptions, TriageReport, scan_source};

mod browser;
mod electron_graph;
mod node_bun;
mod packs;
mod webext_obf;

pub(crate) fn scan_js(path: &str, code: &str) -> TriageReport {
    scan_source(path, code, &ScanOptions::default(), None, false).expect("scan_source")
}

pub(crate) fn has_class(report: &TriageReport, class: VulnClass) -> bool {
    report.findings.iter().any(|f| f.rule_id == class.id())
}

pub(crate) fn temp_workspace(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("geist-test-{name}-{nanos}"));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Builds a minimal stored (method 0) ZIP archive for synthetic extension tests.
pub(crate) fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut local_data = Vec::new();
    let mut central_dir = Vec::new();

    for (name, data) in entries {
        let name_bytes = name.as_bytes();
        let offset = local_data.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;

        // Local file header
        local_data.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        local_data.extend_from_slice(&20u16.to_le_bytes());
        local_data.extend_from_slice(&0u16.to_le_bytes());
        local_data.extend_from_slice(&0u16.to_le_bytes());
        local_data.extend_from_slice(&0u16.to_le_bytes());
        local_data.extend_from_slice(&0u16.to_le_bytes());
        local_data.extend_from_slice(&crc.to_le_bytes());
        local_data.extend_from_slice(&size.to_le_bytes());
        local_data.extend_from_slice(&size.to_le_bytes());
        local_data.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        local_data.extend_from_slice(&0u16.to_le_bytes());
        local_data.extend_from_slice(name_bytes);
        local_data.extend_from_slice(data);

        // Central directory header
        central_dir.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&20u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&crc.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&size.to_le_bytes());
        central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u16.to_le_bytes());
        central_dir.extend_from_slice(&0u32.to_le_bytes());
        central_dir.extend_from_slice(&offset.to_le_bytes());
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = local_data.len() as u32;
    let cd_size = central_dir.len() as u32;
    let count = entries.len() as u16;

    let mut out = local_data;
    out.extend_from_slice(&central_dir);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Wraps a ZIP payload into a minimal CRX3 header (`Cr24`, v3, header_len + pubkey TLV).
pub(crate) fn wrap_crx3(zip: &[u8]) -> Vec<u8> {
    let pubkey = b"geist-synthetic-crx3-pubkey-0123456789abcdef";
    // Outer CrxFileHeader field 2 (sha256_with_rsa proof, tag 0x12) containing field 1 (pubkey, tag 0x0a)
    let mut inner = Vec::new();
    inner.push(0x0a);
    inner.push(pubkey.len() as u8);
    inner.extend_from_slice(pubkey);

    let mut header = Vec::new();
    header.push(0x12);
    header.push(inner.len() as u8);
    header.extend_from_slice(&inner);

    let mut out = Vec::new();
    out.extend_from_slice(b"Cr24");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(header.len() as u32).to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(zip);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}
