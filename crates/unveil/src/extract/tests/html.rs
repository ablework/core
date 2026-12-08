use crate::Options;
use crate::eval::base64_encode;
use crate::extract::html::{decode_png_lsb, extract_canvas_lsb_from_module, extract_from_html};
use crate::extract::inflate::crc32;

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01]; // zlib header
    assert!(raw.len() <= u16::MAX as usize);
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    let len = raw.len() as u16;
    let nlen = !len;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(raw);
    // Adler-32
    let mut a = 1u32;
    let mut b = 0u32;
    for &byte in raw {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_buf = Vec::with_capacity(4 + data.len());
    crc_buf.extend_from_slice(kind);
    crc_buf.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

fn build_lsb_rgb_png(payload: &str) -> Vec<u8> {
    let mut data_bytes = payload.as_bytes().to_vec();
    data_bytes.push(0); // NUL terminator
    let mut bits = Vec::with_capacity(data_bytes.len() * 8);
    for b in data_bytes {
        for shift in (0..8).rev() {
            bits.push((b >> shift) & 1);
        }
    }
    let width = bits.len().div_ceil(3).max(1) as u32;
    let height = 1u32;
    let mut scanlines = Vec::with_capacity(1 + (width as usize) * 3);
    scanlines.push(0u8); // filter=None
    for px in 0..(width as usize) {
        for ch in 0..3 {
            let bit = bits.get(px * 3 + ch).copied().unwrap_or(0);
            scanlines.push(0x40 | bit);
        }
    }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB, non-interlaced

    let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n'];
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib_stored(&scanlines));
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[test]
fn extracts_svg_onload_img_onerror_and_inline_scripts() {
    let html = r#"
    <html>
      <script type="application/json">{"ignored":true}</script>
      <script>console.log("inline_ok");</script>
      <svg width="1px" onload="setTimeout(&quot;alert(1)&quot;, 1)">
        <desc>console.log("from_desc");</desc>
      </svg>
      <img src="x" onerror="fetch('https://example.invalid/s')">
    </html>
    "#;
    let payloads = extract_from_html(html);
    assert!(
        payloads
            .iter()
            .any(|p| p.kind == "html-script" && p.code.contains("inline_ok")),
        "{payloads:?}"
    );
    assert!(
        payloads
            .iter()
            .any(|p| p.kind == "html-onload" && p.code.contains("alert(1)")),
        "{payloads:?}"
    );
    assert!(
        payloads
            .iter()
            .any(|p| p.kind == "html-onerror" && p.code.contains("fetch")),
        "{payloads:?}"
    );
    assert!(
        payloads
            .iter()
            .any(|p| p.kind == "svg-desc" && p.code.contains("from_desc")),
        "{payloads:?}"
    );
}

#[test]
fn decodes_png_canvas_lsb_stego_statically() {
    let png = build_lsb_rgb_png("console.log('canvas_lsb_ok');");
    let decoded = decode_png_lsb(&png).expect("png lsb");
    assert_eq!(decoded, "console.log('canvas_lsb_ok');");

    let b64 = base64_encode(&png).expect("b64");
    let js = format!(
        "var img = 'data:image/png;base64,{b64}'; var d = ctx.getImageData(0,0,10,1).data[0] & 1;"
    );
    let mut idx = 0usize;
    let extracted = extract_canvas_lsb_from_module("index.js", &js, &Options::default(), &mut idx);
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].encoding, "png-lsb");
    assert!(
        extracted[0].code.contains("canvas_lsb_ok"),
        "{}",
        extracted[0].code
    );
}
