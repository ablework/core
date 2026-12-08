use crate::extract::inflate::crc32;
use crate::extract::polyglot::{PolyglotKind, detect_and_carve};
use crate::{Options, Report};
use std::path::Path;

#[test]
fn carves_gif_jpeg_pdf_and_png_polyglots() {
    let gif = b"GIF89a/*dummy*/=1;console.log('gif_js');//";
    let res = detect_and_carve(gif).expect("gif polyglot");
    assert_eq!(res.kind, PolyglotKind::GifJs);
    assert!(res.payloads[0].contains("gif_js"));

    let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF/*hdr*/=1;console.log('jpg_js');//\xFF\xD9";
    let res_jpg = detect_and_carve(jpeg).expect("jpeg polyglot");
    assert_eq!(res_jpg.kind, PolyglotKind::JpegJs);
    assert!(res_jpg.payloads[0].contains("jpg_js"));

    let pdf = b"%PDF-1.7\n1 0 obj << /JS (console.log('pdf_lit')) >> endobj\n2 0 obj << /JS <636f6e736f6c652e6c6f6728277064665f6865782729> >> endobj\n%%EOF";
    let res_pdf = detect_and_carve(pdf).expect("pdf polyglot");
    assert_eq!(res_pdf.kind, PolyglotKind::PdfJs);
    assert!(
        res_pdf.payloads.iter().any(|p| p.contains("pdf_lit")),
        "{:?}",
        res_pdf.payloads
    );
    assert!(
        res_pdf.payloads.iter().any(|p| p.contains("pdf_hex")),
        "{:?}",
        res_pdf.payloads
    );

    // GhostPoster-style PNG post-IEND trailing payload after `===`.
    let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1A, b'\n'];
    png.extend_from_slice(&0u32.to_be_bytes());
    png.extend_from_slice(b"IEND");
    png.extend_from_slice(&crc32(b"IEND").to_be_bytes());
    png.extend_from_slice(b"===console.log('png_iend');");
    let res_png = detect_and_carve(&png).expect("png polyglot");
    assert_eq!(res_png.kind, PolyglotKind::PngJs);
    assert!(res_png.payloads[0].contains("png_iend"));
}

#[test]
fn report_run_carves_gif_polyglot_end_to_end() {
    let report = Report::run(
        Path::new("payload.gif"),
        "GIF89a/*\x01*/=1;console.log(1 + 2);//",
        &Options::default(),
    );
    assert!(
        report.files[0].contents.contains("console.log(3)"),
        "{}",
        report.files[0].contents
    );
    assert!(
        report.manifest.modules[0]
            .issues
            .iter()
            .any(|i| i.kind == "polyglot")
    );
}
