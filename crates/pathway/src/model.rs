//! Canonical communication contract types for `crates/pathway`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Result alias for `pathway`.
pub type Result<T> = std::result::Result<T, PathwayError>;

/// Errors produced by `crates/pathway`.
#[derive(Debug, Error)]
pub enum PathwayError {
    #[error("invalid specification or document: {0}")]
    Parse(String),
    #[error("json parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("graph error: {0}")]
    Graph(#[from] graph::GraphError),
    #[error("vault error: {0}")]
    Vault(#[from] vault::VaultError),
}

/// High-level protocol / application transport classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Http,
    Graphql,
    GrpcWeb,
    WebSocket,
    Sse,
    Soap,
    JsonRpc,
    ServerAction,
    Trpc,
    SpaRoute,
    DeepLink,
    ThirdPartyCloud,
}

impl Protocol {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Graphql => "graphql",
            Self::GrpcWeb => "grpc_web",
            Self::WebSocket => "ws",
            Self::Sse => "sse",
            Self::Soap => "soap",
            Self::JsonRpc => "jsonrpc",
            Self::ServerAction => "server_action",
            Self::Trpc => "trpc",
            Self::SpaRoute => "spa_route",
            Self::DeepLink => "deep_link",
            Self::ThirdPartyCloud => "cloud",
        }
    }
}

/// Where an input parameter is transmitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Path,
    Query,
    Header,
    Cookie,
    Body,
    Matrix,
}

/// One discovered input or output parameter/field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub location: ParamLocation,
    pub inferred_type: String,
    pub required: bool,
    pub is_file_upload: bool,
    pub sample_values: Vec<String>,
    pub sources: BTreeSet<String>,
}

/// Extracted client-wrapper configuration (e.g. `axios.create({ baseURL, withCredentials })`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientProfile {
    pub binding_name: String,
    pub base_url: Option<String>,
    pub with_credentials: bool,
    pub default_headers: BTreeMap<String, String>,
    pub auth_hint: Option<String>,
}

/// Canonicalized endpoint / RPC / channel contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pathway {
    pub origin: Option<String>,
    pub protocol: Protocol,
    pub method: String,
    pub path_template: String,
    /// Discriminating operation name (GraphQL op, gRPC method, JSON-RPC method, `SOAPAction`, PHP `action=`).
    pub operation: Option<String>,
    pub params: Vec<ParamSpec>,
    pub response_fields: BTreeSet<String>,
    pub content_type: Option<String>,
    pub auth_hint: Option<String>,
    pub with_credentials: bool,
    pub accepts_upload: bool,
    pub guard_hints: BTreeSet<String>,
    pub examples: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    pub sensitive_params: BTreeSet<String>,
}

impl Pathway {
    /// Returns the canonical `schema::endpoint_id` key for this pathway.
    #[must_use]
    pub fn canonical_id(&self) -> Option<String> {
        let target = match &self.origin {
            Some(orig) => format!("{}{}", orig.trim_end_matches('/'), self.path_template),
            None => self.path_template.clone(),
        };
        schema::endpoint_id(
            self.protocol.slug(),
            &self.method,
            &target,
            self.operation.as_deref(),
        )
    }

    /// Merges another observation of the same canonical pathway into `self`.
    pub fn merge_from(&mut self, other: Self) {
        if self.origin.is_none() {
            self.origin = other.origin;
        }
        if self.content_type.is_none() {
            self.content_type = other.content_type;
        }
        if self.auth_hint.is_none() {
            self.auth_hint = other.auth_hint;
        }
        self.with_credentials |= other.with_credentials;
        self.accepts_upload |= other.accepts_upload;
        self.response_fields.extend(other.response_fields);
        self.guard_hints.extend(other.guard_hints);
        self.examples.extend(other.examples);
        self.sources.extend(other.sources);
        self.sensitive_params.extend(other.sensitive_params);

        for incoming in other.params {
            if let Some(existing) = self
                .params
                .iter_mut()
                .find(|p| p.name == incoming.name && p.location == incoming.location)
            {
                existing.required |= incoming.required;
                existing.is_file_upload |= incoming.is_file_upload;
                existing.sources.extend(incoming.sources);
                for val in incoming.sample_values {
                    if existing.sample_values.len() < 4 && !existing.sample_values.contains(&val) {
                        existing.sample_values.push(val);
                    }
                }
            } else {
                self.params.push(incoming);
            }
        }
    }
}

/// Complete extraction output for one or more artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathwayReport {
    pub pathways: Vec<Pathway>,
    pub client_profiles: Vec<ClientProfile>,
    pub lazy_chunks: BTreeSet<String>,
}

impl PathwayReport {
    /// Deduplicates and merges pathways sharing identical canonical keys.
    pub fn merge_pathway(&mut self, pathway: Pathway) {
        let key = pathway.canonical_id();
        if let Some(existing) = self
            .pathways
            .iter_mut()
            .find(|p| p.canonical_id() == key && key.is_some())
        {
            existing.merge_from(pathway);
        } else {
            self.pathways.push(pathway);
        }
    }
}
