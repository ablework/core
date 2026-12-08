//! Pure-Rust RFC 1951 (DEFLATE), RFC 1950 (zlib), and RFC 1952 (gzip)
//! decompressor with a strict zip-bomb output-size cap.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::missing_errors_doc,
    clippy::must_use_candidate
)]

const MAX_BITS: usize = 15;

/// Auto-detects gzip (`1F 8B 08`) or zlib (`78 xx`) framing and decompresses up
/// to `max_output` bytes.
pub fn decompress_auto(data: &[u8], max_output: usize) -> Option<(&'static str, Vec<u8>)> {
    if data.len() >= 10 && data[0] == 0x1F && data[1] == 0x8B && data[2] == 0x08 {
        return inflate_gzip(data, max_output).ok().map(|v| ("gzip", v));
    }
    if data.len() >= 6
        && (data[0] & 0x0F) == 8
        && (data[0] >> 4) <= 7
        && ((u16::from(data[0]) << 8) | u16::from(data[1])) % 31 == 0
    {
        return inflate_zlib(data, max_output).ok().map(|v| ("zlib", v));
    }
    None
}

/// Decompresses an RFC 1952 gzip stream up to `max_output` bytes.
pub fn inflate_gzip(data: &[u8], max_output: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() < 18 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return Err("invalid gzip header");
    }
    let flg = data[3];
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        // FEXTRA
        if pos + 2 > data.len() {
            return Err("truncated gzip extra");
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.checked_add(2 + xlen).ok_or("gzip extra overflow")?;
    }
    if (flg & 0x08) != 0 {
        // FNAME (NUL-terminated)
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x10) != 0 {
        // FCOMMENT (NUL-terminated)
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if (flg & 0x02) != 0 {
        // FHCRC
        pos += 2;
    }
    if pos + 8 > data.len() {
        return Err("truncated gzip stream");
    }
    let out = inflate_raw(&data[pos..data.len() - 8], max_output)?;
    let trailer = &data[data.len() - 8..];
    let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc32(&out) != expected_crc {
        return Err("gzip CRC32 mismatch");
    }
    if (out.len() as u32) != expected_isize {
        return Err("gzip ISIZE mismatch");
    }
    Ok(out)
}

/// Decompresses an RFC 1950 zlib stream up to `max_output` bytes.
pub fn inflate_zlib(data: &[u8], max_output: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() < 6 {
        return Err("truncated zlib header");
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return Err("unsupported zlib method");
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err("invalid zlib checksum");
    }
    if (flg & 0x20) != 0 {
        return Err("zlib preset dictionary unsupported");
    }
    let out = inflate_raw(&data[2..data.len() - 4], max_output)?;
    let trailer = &data[data.len() - 4..];
    let expected_adler = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    if adler32(&out) != expected_adler {
        return Err("zlib Adler32 mismatch");
    }
    Ok(out)
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in bytes {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Decompresses a raw RFC 1951 DEFLATE stream (stored, fixed Huffman, dynamic
/// Huffman) up to `max_output` bytes.
pub fn inflate_raw(data: &[u8], max_output: usize) -> Result<Vec<u8>, &'static str> {
    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_le()? as usize;
                let nlen = reader.read_u16_le()? as usize;
                if (len ^ 0xFFFF) != nlen {
                    return Err("stored block length mismatch");
                }
                if out.len().saturating_add(len) > max_output {
                    return Err("deflate output cap exceeded");
                }
                let slice = reader.read_bytes(len)?;
                out.extend_from_slice(slice);
            }
            1 => {
                let (lit_table, dist_table) = fixed_tables()?;
                decode_block(&mut reader, &lit_table, &dist_table, &mut out, max_output)?;
            }
            2 => {
                let (lit_table, dist_table) = read_dynamic_tables(&mut reader)?;
                decode_block(&mut reader, &lit_table, &dist_table, &mut out, max_output)?;
            }
            _ => return Err("invalid deflate block type"),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u8) -> Result<(), &'static str> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err("unexpected EOF in deflate stream");
            }
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, &'static str> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_count & 7;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }

    fn read_u16_le(&mut self) -> Result<u16, &'static str> {
        let lo = self.read_bits(8)? as u8;
        let hi = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let buffered_bytes = (self.bit_count / 8) as usize;
        self.byte_pos = self.byte_pos.saturating_sub(buffered_bytes);
        self.bit_buf = 0;
        self.bit_count = 0;
        let end = self
            .byte_pos
            .checked_add(len)
            .ok_or("byte length overflow")?;
        if end > self.data.len() {
            return Err("unexpected EOF in stored block");
        }
        let slice = &self.data[self.byte_pos..end];
        self.byte_pos = end;
        Ok(slice)
    }
}

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            if usize::from(len) > MAX_BITS {
                return Err("huffman code too long");
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }
        let mut offsets = [0u16; MAX_BITS + 1];
        let mut total = 0u16;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total = total
                .checked_add(counts[bits])
                .ok_or("huffman table overflow")?;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = usize::from(offsets[usize::from(len)]);
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, &'static str> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for bits in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                return self
                    .symbols
                    .get((index + (code - first)) as usize)
                    .copied()
                    .ok_or("invalid huffman symbol");
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid huffman code")
    }
}

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), &'static str> {
    let mut lit_lengths = [0u8; 288];
    for len in &mut lit_lengths[0..144] {
        *len = 8;
    }
    for len in &mut lit_lengths[144..256] {
        *len = 9;
    }
    for len in &mut lit_lengths[256..280] {
        *len = 7;
    }
    for len in &mut lit_lengths[280..288] {
        *len = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&lit_lengths)?,
        HuffmanTable::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), &'static str> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err("invalid dynamic huffman header");
    }
    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[CL_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let repeat = reader.read_bits(2)? as usize + 3;
                let prev = *lengths.last().ok_or("repeat with no previous length")?;
                for _ in 0..repeat {
                    if lengths.len() >= total {
                        return Err("code length overflow");
                    }
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                for _ in 0..repeat {
                    if lengths.len() >= total {
                        return Err("code length overflow");
                    }
                    lengths.push(0);
                }
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                for _ in 0..repeat {
                    if lengths.len() >= total {
                        return Err("code length overflow");
                    }
                    lengths.push(0);
                }
            }
            _ => return Err("invalid code length symbol"),
        }
    }
    let lit = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((lit, dist))
}

fn decode_block(
    reader: &mut BitReader<'_>,
    lit_table: &HuffmanTable,
    dist_table: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), &'static str> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    loop {
        let sym = lit_table.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output {
                    return Err("deflate output cap exceeded");
                }
                out.push(sym as u8);
            }
            256 => break,
            257..=285 => {
                let li = usize::from(sym - 257);
                let length = usize::from(LEN_BASE[li]) + reader.read_bits(LEN_EXTRA[li])? as usize;
                let dist_sym = dist_table.decode(reader)?;
                if dist_sym >= 30 {
                    return Err("invalid distance symbol");
                }
                let di = usize::from(dist_sym);
                let dist = usize::from(DIST_BASE[di]) + reader.read_bits(DIST_EXTRA[di])? as usize;
                if dist == 0 || dist > out.len() {
                    return Err("invalid back-reference distance");
                }
                if out.len().saturating_add(length) > max_output {
                    return Err("deflate output cap exceeded");
                }
                for _ in 0..length {
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
            _ => return Err("invalid literal/length symbol"),
        }
    }
    Ok(())
}
