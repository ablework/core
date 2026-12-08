//! Minimal pure-Rust HTTP/HTTPS GET client built on the workspace's existing
//! `rustls` + `rustls-pemfile` crates, behind an injectable [`Fetcher`] trait
//! for deterministic offline tests.

use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::{ExtError, Result};

const MAX_REDIRECTS: usize = 8;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Raw HTTP response returned by a [`Fetcher`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Injectable HTTP GET interface so store resolvers and installers are 100%
/// testable without touching the network.
pub trait Fetcher {
    fn get(&self, url: &str) -> Result<HttpResponse>;
}

/// Pure-Rust HTTP/1.1 + TLS (`rustls`) fetcher using system CA certificates.
pub struct RustlsFetcher {
    tls_config: Arc<ClientConfig>,
}

impl RustlsFetcher {
    pub fn new() -> Result<Self> {
        let mut roots = RootCertStore::empty();
        let cert_paths = [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
            "/etc/ssl/ca-bundle.pem",
        ];
        let mut loaded = 0usize;
        for path in cert_paths {
            if let Ok(file) = File::open(path) {
                let mut reader = BufReader::new(file);
                for cert in rustls_pemfile::certs(&mut reader).flatten() {
                    if roots.add(cert).is_ok() {
                        loaded += 1;
                    }
                }
                if loaded > 0 {
                    break;
                }
            }
        }
        if loaded == 0 {
            return Err(ExtError::Fetch(
                "no system CA certificates found for TLS verification".to_owned(),
            ));
        }
        let tls_config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            tls_config: Arc::new(tls_config),
        })
    }
}

impl Fetcher for RustlsFetcher {
    fn get(&self, url: &str) -> Result<HttpResponse> {
        let mut current = url.to_owned();
        for _ in 0..=MAX_REDIRECTS {
            let parsed = parse_http_url(&current)?;
            let raw = self.get_once(&parsed)?;
            if matches!(raw.status, 301 | 302 | 303 | 307 | 308) {
                let loc = raw.location.ok_or_else(|| {
                    ExtError::Fetch(format!(
                        "HTTP {} redirect missing Location header",
                        raw.status
                    ))
                })?;
                current = resolve_redirect(&parsed, &loc);
                continue;
            }
            return Ok(HttpResponse {
                status: raw.status,
                body: raw.body,
            });
        }
        Err(ExtError::Fetch(format!(
            "too many redirects fetching {url}"
        )))
    }
}

struct ParsedUrl<'a> {
    https: bool,
    host: &'a str,
    port: u16,
    path_and_query: &'a str,
}

struct RawResponse {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

impl RustlsFetcher {
    fn get_once(&self, parsed: &ParsedUrl<'_>) -> Result<RawResponse> {
        let addr = format!("{}:{}", parsed.host, parsed.port);
        let tcp = TcpStream::connect(&addr)
            .map_err(|e| ExtError::Fetch(format!("connect {addr}: {e}")))?;
        let _ = tcp.set_read_timeout(Some(CONNECT_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(CONNECT_TIMEOUT));

        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: zeitgeist-ext/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, parsed.host
        );

        let mut raw_bytes = Vec::new();
        if parsed.https {
            let server_name = ServerName::try_from(parsed.host.to_owned())
                .map_err(|_| ExtError::Fetch(format!("invalid TLS host {:?}", parsed.host)))?;
            let conn = ClientConnection::new(Arc::clone(&self.tls_config), server_name)
                .map_err(|e| ExtError::Fetch(format!("TLS handshake init: {e}")))?;
            let mut stream = StreamOwned::new(conn, tcp);
            stream
                .write_all(req.as_bytes())
                .map_err(|e| ExtError::Fetch(format!("TLS write: {e}")))?;
            read_capped(&mut stream, &mut raw_bytes)?;
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes())
                .map_err(|e| ExtError::Fetch(format!("HTTP write: {e}")))?;
            read_capped(&mut tcp, &mut raw_bytes)?;
        }

        parse_http_response(&raw_bytes)
    }
}

fn read_capped<R: Read>(reader: &mut R, out: &mut Vec<u8>) -> Result<()> {
    let mut buf = [0u8; 16_384];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_BODY_BYTES {
                    return Err(ExtError::Fetch(format!(
                        "response exceeds {MAX_BODY_BYTES} byte limit"
                    )));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(ExtError::Fetch(format!("read failed: {e}"))),
        }
    }
    Ok(())
}

fn parse_http_url(url: &str) -> Result<ParsedUrl<'_>> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ExtError::InvalidSpec(format!(
            "unsupported URL scheme: {url}"
        )));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => {
            let port = p
                .parse::<u16>()
                .map_err(|_| ExtError::InvalidSpec(format!("invalid port in {url}")))?;
            (h, port)
        }
        _ => (authority, if https { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(ExtError::InvalidSpec(format!("missing host in {url}")));
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

fn resolve_redirect(base: &ParsedUrl<'_>, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        location.to_owned()
    } else {
        let scheme = if base.https { "https" } else { "http" };
        if location.starts_with('/') {
            format!("{scheme}://{}{location}", base.host)
        } else {
            format!("{scheme}://{}/{location}", base.host)
        }
    }
}

fn parse_http_response(raw: &[u8]) -> Result<RawResponse> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            ExtError::Fetch("malformed HTTP response (missing header terminator)".to_owned())
        })?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| ExtError::Fetch("HTTP headers are not UTF-8".to_owned()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ExtError::Fetch("missing HTTP status line".to_owned()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| ExtError::Fetch(format!("invalid HTTP status line: {status_line:?}")))?;

    let mut location = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "location" {
                location = Some(val.to_owned());
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body_raw = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(RawResponse {
        status,
        location,
        body,
    })
}

fn decode_chunked(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(crlf) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&input[pos..pos + crlf])
            .map_err(|_| ExtError::Fetch("invalid chunk size encoding".to_owned()))?;
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| ExtError::Fetch(format!("invalid chunk size {hex:?}")))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > input.len() {
            return Err(ExtError::Fetch("truncated HTTP chunk".to_owned()));
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}
