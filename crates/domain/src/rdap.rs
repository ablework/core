//! RFC 9083 RDAP domain and IP enrichment client.

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use schema::normalize_domain;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{DomainError, Result};
use crate::subdomains::HttpTextFetcher;

/// Parsed RDAP registration record for a domain or IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdapReport {
    pub query: String,
    pub object_class: String,
    pub handle: Option<String>,
    pub name: Option<String>,
    pub registrar: Option<String>,
    pub organization: Option<String>,
    pub country: Option<String>,
    pub cidr: Option<String>,
    pub asn: Option<u32>,
    pub status: Vec<String>,
    pub nameservers: Vec<String>,
    pub registered_at: Option<String>,
    pub expires_at: Option<String>,
}

/// Injectable async RDAP client.
pub trait RdapClient: Send + Sync {
    /// Looks up RDAP registration data for a domain.
    fn lookup_domain<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RdapReport>> + Send + 'a>>;

    /// Looks up RDAP registration data for an IP address.
    fn lookup_ip<'a>(
        &'a self,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Result<RdapReport>> + Send + 'a>>;
}

/// HTTP RDAP client targeting `rdap.org` (or a configurable base URL).
pub struct HttpRdapClient {
    fetcher: Arc<dyn HttpTextFetcher>,
    base_url: String,
}

impl HttpRdapClient {
    /// Creates a client using `https://rdap.org`.
    #[must_use]
    pub fn new(fetcher: Arc<dyn HttpTextFetcher>) -> Self {
        Self::with_base_url(fetcher, "https://rdap.org")
    }

    /// Creates a client using a custom RDAP base URL.
    #[must_use]
    pub fn with_base_url(fetcher: Arc<dyn HttpTextFetcher>, base_url: impl Into<String>) -> Self {
        Self {
            fetcher,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
        }
    }
}

impl RdapClient for HttpRdapClient {
    fn lookup_domain<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RdapReport>> + Send + 'a>> {
        Box::pin(async move {
            let url = format!("{}/domain/{domain}", self.base_url);
            let body = self.fetcher.get_text(&url).await?;
            parse_rdap_json(domain, &body)
        })
    }

    fn lookup_ip<'a>(
        &'a self,
        ip: IpAddr,
    ) -> Pin<Box<dyn Future<Output = Result<RdapReport>> + Send + 'a>> {
        Box::pin(async move {
            let query = ip.to_string();
            let url = format!("{}/ip/{query}", self.base_url);
            let body = self.fetcher.get_text(&url).await?;
            parse_rdap_json(&query, &body)
        })
    }
}

/// Parses an RFC 9083 RDAP JSON response into [`RdapReport`].
///
/// # Errors
///
/// Returns [`DomainError::Rdap`] if the payload is not valid JSON or lacks an object root.
pub fn parse_rdap_json(query: &str, body: &str) -> Result<RdapReport> {
    let val: Value = serde_json::from_str(body)
        .map_err(|err| DomainError::Rdap(format!("invalid JSON: {err}")))?;
    let Some(obj) = val.as_object() else {
        return Err(DomainError::Rdap(
            "RDAP response root must be a JSON object".into(),
        ));
    };

    let object_class = str_field(obj, "objectClassName").unwrap_or_default();
    let handle = str_field(obj, "handle");
    let name = str_field(obj, "ldhName").or_else(|| str_field(obj, "name"));
    let country = str_field(obj, "country");
    let cidr = extract_cidr(obj);
    let asn = extract_asn(obj);
    let status = extract_strings(obj.get("status"));
    let nameservers = extract_nameservers(obj.get("nameservers"));
    let (registered_at, expires_at) = extract_events(obj.get("events"));
    let (registrar, organization) = extract_entities(obj.get("entities"));

    Ok(RdapReport {
        query: query.to_owned(),
        object_class,
        handle,
        name,
        registrar,
        organization,
        country,
        cidr,
        asn,
        status,
        nameservers,
        registered_at,
        expires_at,
    })
}

fn str_field(obj: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn extract_strings(val: Option<&Value>) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                set.insert(s.to_owned());
            }
        }
    }
    set.into_iter().collect()
}

fn extract_nameservers(val: Option<&Value>) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(arr) = val.and_then(Value::as_array) {
        for item in arr {
            if let Some(ldh) = item.get("ldhName").and_then(Value::as_str)
                && let Some(norm) = normalize_domain(ldh)
            {
                set.insert(norm);
            }
        }
    }
    set.into_iter().collect()
}

fn extract_events(val: Option<&Value>) -> (Option<String>, Option<String>) {
    let mut registered = None;
    let mut expires = None;
    if let Some(arr) = val.and_then(Value::as_array) {
        for item in arr {
            let action = item.get("eventAction").and_then(Value::as_str);
            let date = item.get("eventDate").and_then(Value::as_str);
            match (action, date) {
                (Some("registration"), Some(d)) => registered = Some(d.to_owned()),
                (Some("expiration"), Some(d)) => expires = Some(d.to_owned()),
                _ => {}
            }
        }
    }
    (registered, expires)
}

fn extract_cidr(obj: &serde_json::Map<String, Value>) -> Option<String> {
    if let Some(cidrs) = obj.get("cidr0_cidrs").and_then(Value::as_array) {
        for entry in cidrs {
            let prefix = entry
                .get("v4prefix")
                .or_else(|| entry.get("v6prefix"))
                .and_then(Value::as_str);
            let len = entry.get("length").and_then(Value::as_u64);
            if let (Some(prefix), Some(len)) = (prefix, len)
                && let Some(cidr) = schema::cidr_id(&format!("{prefix}/{len}"))
            {
                return cidr.strip_prefix("cidr:").map(str::to_owned);
            }
        }
    }
    None
}

fn extract_asn(obj: &serde_json::Map<String, Value>) -> Option<u32> {
    if let Some(arr) = obj
        .get("arin_originas0_originautnums")
        .and_then(Value::as_array)
        && let Some(first) = arr.first().and_then(Value::as_u64)
        && let Ok(asn) = u32::try_from(first)
    {
        return Some(asn);
    }
    obj.get("startAutnum")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn extract_entities(val: Option<&Value>) -> (Option<String>, Option<String>) {
    let mut registrar = None;
    let mut organization = None;
    if let Some(arr) = val.and_then(Value::as_array) {
        for entity in arr {
            let roles = extract_strings(entity.get("roles"));
            let fn_name = extract_vcard_fn(entity.get("vcardArray"));
            if let Some(name) = fn_name {
                if roles.iter().any(|r| r == "registrar") && registrar.is_none() {
                    registrar = Some(name.clone());
                }
                if roles
                    .iter()
                    .any(|r| r == "registrant" || r == "technical" || r == "administrative")
                    && organization.is_none()
                {
                    organization = Some(name);
                }
            }
        }
    }
    (registrar, organization)
}

fn extract_vcard_fn(vcard: Option<&Value>) -> Option<String> {
    let items = vcard?.as_array()?.get(1)?.as_array()?;
    for prop in items {
        let Some(fields) = prop.as_array() else {
            continue;
        };
        if fields.first().and_then(Value::as_str) == Some("fn")
            && let Some(name) = fields.get(3).and_then(Value::as_str)
        {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}
