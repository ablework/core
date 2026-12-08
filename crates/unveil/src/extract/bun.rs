//! Pure-Rust Bun Single-File Executable (`\n---- Bun! ----\n`) module
//! extractor with strict bounds checking and zero native code execution.

use serde::Serialize;

const BUN_TRAILER: &[u8] = b"\n---- Bun! ----\n";
const MAX_BUN_MODULE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUN_MODULES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BunExtractedModule {
    pub name: String,
    pub code: String,
    pub sourcemap: Option<String>,
    pub is_entry: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BunBundle {
    pub entry_point_id: u32,
    pub flags: u32,
    pub modules: Vec<BunExtractedModule>,
}

/// Inspects a binary buffer for Bun's `\n---- Bun! ----\n` single-file
/// executable trailer and extracts embedded JavaScript/TypeScript modules and
/// inline source maps safely.
#[must_use]
pub fn extract_bun_sfe(bytes: &[u8]) -> Option<BunBundle> {
    let marker_pos = bytes
        .windows(BUN_TRAILER.len())
        .rposition(|w| w == BUN_TRAILER)?;
    // Support both fixed-offset Offsets block placed immediately before trailer
    // (`byte_count: u64`, `modules_ptr_offset: u32`, `modules_ptr_len: u32`,
    // `entry_point_id: u32`, `compile_argv_ptr: u32`, `compile_argv_len: u32`, `flags: u32` = 32 bytes)
    // and payload-relative Offsets block following the trailer.
    let offsets = if marker_pos >= 32 {
        read_offsets(&bytes[marker_pos - 32..marker_pos])?
    } else if marker_pos + BUN_TRAILER.len() + 32 <= bytes.len() {
        read_offsets(&bytes[marker_pos + BUN_TRAILER.len()..marker_pos + BUN_TRAILER.len() + 32])?
    } else {
        return None;
    };

    let data_base = marker_pos.saturating_sub(usize::try_from(offsets.byte_count).ok()?);
    let mod_start = data_base.checked_add(offsets.modules_offset as usize)?;
    let mod_end = mod_start.checked_add(offsets.modules_length as usize)?;
    if mod_end > bytes.len() || offsets.modules_length as usize > MAX_BUN_MODULE_BYTES * 4 {
        return None;
    }

    let table = &bytes[mod_start..mod_end];
    let modules = parse_module_graph_table(table, data_base, bytes, offsets.entry_point_id)?;
    (!modules.is_empty()).then_some(BunBundle {
        entry_point_id: offsets.entry_point_id,
        flags: offsets.flags,
        modules,
    })
}

struct Offsets {
    byte_count: u64,
    modules_offset: u32,
    modules_length: u32,
    entry_point_id: u32,
    flags: u32,
}

fn read_u64_le(slice: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = slice.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn read_u32_le(slice: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = slice.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_offsets(slice: &[u8]) -> Option<Offsets> {
    Some(Offsets {
        byte_count: read_u64_le(slice, 0)?,
        modules_offset: read_u32_le(slice, 8)?,
        modules_length: read_u32_le(slice, 12)?,
        entry_point_id: read_u32_le(slice, 16)?,
        // [20..28] reserved/compile_exec_argv
        flags: read_u32_le(slice, 28)?,
    })
}

/// Parses Bun `StandaloneModuleGraph` binary records (`name_ptr`, `contents_ptr`,
/// `sourcemap_ptr`, `bytecode_ptr` or compact StringPointer pairs `[offset: u32, length: u32]`).
fn parse_module_graph_table(
    table: &[u8],
    base: usize,
    whole: &[u8],
    entry_id: u32,
) -> Option<Vec<BunExtractedModule>> {
    // Each compact record = 3x StringPointer (offset: u32, len: u32) + flags: u32 + encoding: u32 = 32 bytes.
    // Also tolerate 24-byte (name ptr+len, code ptr+len, map ptr+len) records.
    let stride = if table.len().is_multiple_of(32) {
        32usize
    } else if table.len().is_multiple_of(24) {
        24usize
    } else {
        return None;
    };
    let count = table.len() / stride;
    if count == 0 || count > MAX_BUN_MODULES {
        return None;
    }

    let read_str = |rec: &[u8], pos: usize| -> Option<String> {
        let off = u32::from_le_bytes(rec.get(pos..pos + 4)?.try_into().ok()?) as usize;
        let len = u32::from_le_bytes(rec.get(pos + 4..pos + 8)?.try_into().ok()?) as usize;
        if len == 0 || len > MAX_BUN_MODULE_BYTES {
            return None;
        }
        let s = base.checked_add(off)?;
        let e = s.checked_add(len)?;
        let raw = whole.get(s..e)?;
        std::str::from_utf8(raw).ok().map(ToOwned::to_owned)
    };

    let mut modules = Vec::with_capacity(count);
    for (idx, rec) in table.chunks_exact(stride).enumerate() {
        let name = read_str(rec, 0)?;
        let code = read_str(rec, 8)?;
        let sourcemap = read_str(rec, 16);
        modules.push(BunExtractedModule {
            name,
            code,
            sourcemap,
            is_entry: idx as u32 == entry_id,
        });
    }
    Some(modules)
}
