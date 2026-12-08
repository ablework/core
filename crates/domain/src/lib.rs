//! Scoped domain reconnaissance engine: Subdomains, DNS, TLS/CT, RDAP, and
//! governed Web probing + JS harvesting into Vault.
//!
//! Enforces fail-closed target scope and SSRF IP blocking before every lookup
//! or connection, and emits domain-agnostic facts using [`schema`] vocabulary
//! into [`graph::GraphStore`].

pub mod dns;
pub mod egress;
pub mod engine;
pub mod error;
pub mod graph_emit;
pub mod rdap;
pub mod scope;
pub mod subdomains;
pub mod tls;
pub mod web;

#[cfg(test)]
mod tests;

pub use dns::{
    DnsReport, DnsResolver, HickoryDnsResolver, MxRecord, TxtSignal, WildcardProfile,
    detect_wildcard, extract_dns_pivot_hosts, parse_txt_records,
};
pub use egress::{BotCheckpoint, EgressGovernor, NoiseProfile, detect_bot_checkpoint};
pub use engine::{ReconEngine, ReconEvent, ReconRequest, ReconSummary};
pub use error::{DomainError, Result};
pub use graph_emit::{emit_dns, emit_rdap, emit_subdomains, emit_tls, emit_web_probe};
pub use rdap::{HttpRdapClient, RdapClient, RdapReport, parse_rdap_json};
pub use scope::{NetworkConfig, ReconMode, Scope, install_crypto_provider, is_public_ip};
pub use subdomains::{
    CertspotterSource, CrtShSource, DEFAULT_SUBDOMAIN_WORDS, HttpTextFetcher, ReqwestFetcher,
    SubdomainCandidate, SubdomainOptions, SubdomainSource, expand_wordlist, generate_permutations,
    parse_certspotter_json, parse_crtsh_json,
};
pub use tls::{CertInfo, RustlsTlsInspector, TlsInspector, TlsReport, parse_der_cert};
pub use web::{
    HarvestedAsset, HttpResponseData, ReqwestWebFetcher, WebFetcher, WebProbeOptions,
    WebProbeReport, extract_html_title, extract_script_refs, extract_security_headers,
    extract_source_map_url, probe_and_harvest,
};
