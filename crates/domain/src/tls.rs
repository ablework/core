//! Direct TLS handshake and X.509 certificate inspection (rustls + x509-parser).

use std::collections::BTreeSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::digest::{SHA256, digest};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer as _, X509Certificate, X509Name};

use crate::error::{DomainError, Result};
use crate::scope::install_crypto_provider;

/// Parsed X.509 certificate metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    pub sha256: String,
    pub subject_cn: Option<String>,
    pub subject_org: Option<String>,
    pub issuer_cn: Option<String>,
    pub issuer_org: Option<String>,
    pub not_before: String,
    pub not_after: String,
    pub sans: Vec<String>,
    pub is_ca: bool,
}

/// TLS certificate chain captured from one `(host, port, ip)` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsReport {
    pub host: String,
    pub port: u16,
    pub ip: String,
    pub verified: bool,
    pub chain: Vec<CertInfo>,
}

/// Injectable async TLS certificate inspector.
pub trait TlsInspector: Send + Sync {
    /// Connects to `ip:port` using SNI `host` and extracts the presented chain.
    fn inspect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Result<TlsReport>> + Send + 'a>>;
}

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Pure-Rust TLS inspector using `tokio-rustls` + `webpki-roots` + `x509-parser`.
pub struct RustlsTlsInspector {
    timeout: Duration,
    roots: Arc<RootCertStore>,
}

impl RustlsTlsInspector {
    /// Builds a TLS inspector using Mozilla's `webpki-roots`.
    #[must_use]
    pub fn new(timeout: Duration) -> Self {
        install_crypto_provider();
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self {
            timeout,
            roots: Arc::new(roots),
        }
    }
}

impl TlsInspector for RustlsTlsInspector {
    fn inspect<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Result<TlsReport>> + Send + 'a>> {
        Box::pin(async move {
            let captured = Arc::new(Mutex::new(CapturedChain::default()));
            let verifier =
                CaptureCertVerifier::new(Arc::clone(&self.roots), Arc::clone(&captured))?;

            let config = ClientConfig::builder_with_provider(ring_provider())
                .with_safe_default_protocol_versions()
                .map_err(|err| DomainError::Tls(err.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
                .with_no_client_auth();

            let server_name = ServerName::try_from(host.to_owned())
                .map_err(|err| DomainError::InvalidInput(format!("invalid SNI {host:?}: {err}")))?;
            let addr = SocketAddr::new(ip, port);

            let stream = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| DomainError::Timeout(format!("TCP connect {addr}")))?
                .map_err(|err| DomainError::Tls(format!("TCP connect {addr}: {err}")))?;

            let connector = TlsConnector::from(Arc::new(config));
            let _tls = tokio::time::timeout(self.timeout, connector.connect(server_name, stream))
                .await
                .map_err(|_| DomainError::Timeout(format!("TLS handshake {host}@{addr}")))?
                .map_err(|err| DomainError::Tls(format!("TLS handshake {host}@{addr}: {err}")))?;

            let guard = captured
                .lock()
                .map_err(|_| DomainError::Tls("captured cert lock poisoned".into()))?;
            let mut chain = Vec::with_capacity(guard.ders.len());
            for der in &guard.ders {
                chain.push(parse_der_cert(der)?);
            }

            Ok(TlsReport {
                host: host.to_owned(),
                port,
                ip: ip.to_string(),
                verified: guard.verified,
                chain,
            })
        })
    }
}

/// Parses one DER-encoded X.509 certificate into [`CertInfo`].
///
/// # Errors
///
/// Returns [`DomainError::Tls`] if the DER payload is malformed.
pub fn parse_der_cert(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|err| DomainError::Tls(format!("X.509 parse error: {err}")))?;
    let sha256 = sha256_hex(der);

    let mut sans = BTreeSet::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if let GeneralName::DNSName(dns) = name {
                let trimmed = dns.trim();
                if !trimmed.is_empty() {
                    sans.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }

    let validity = cert.validity();
    Ok(CertInfo {
        sha256,
        subject_cn: first_cn(cert.subject()),
        subject_org: first_org(cert.subject()),
        issuer_cn: first_cn(cert.issuer()),
        issuer_org: first_org(cert.issuer()),
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        sans: sans.into_iter().collect(),
        is_ca: cert.is_ca(),
    })
}

fn first_cn(name: &X509Name<'_>) -> Option<String> {
    name.iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_owned)
}

fn first_org(name: &X509Name<'_>) -> Option<String> {
    name.iter_organization()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_owned)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let sum = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for byte in sum.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[derive(Debug, Default)]
struct CapturedChain {
    verified: bool,
    ders: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct CaptureCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    captured: Arc<Mutex<CapturedChain>>,
}

impl CaptureCertVerifier {
    fn new(roots: Arc<RootCertStore>, captured: Arc<Mutex<CapturedChain>>) -> Result<Self> {
        let inner = WebPkiServerVerifier::builder_with_provider(roots, ring_provider())
            .build()
            .map_err(|err| DomainError::Tls(format!("webpki verifier init failed: {err}")))?;
        Ok(Self { inner, captured })
    }
}

impl ServerCertVerifier for CaptureCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        let verified = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok();
        if let Ok(mut guard) = self.captured.lock() {
            guard.verified = verified;
            guard.ders.clear();
            guard.ders.push(end_entity.as_ref().to_vec());
            for cert in intermediates {
                guard.ders.push(cert.as_ref().to_vec());
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}
