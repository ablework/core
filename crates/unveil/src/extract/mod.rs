//! Bundle detection, embedded payload extractors, and source-map parsing.

pub(crate) mod bun;
pub(crate) mod bundle;
pub(crate) mod chunk;
pub(crate) mod data_uri;
pub(crate) mod esm;
pub(crate) mod gtm;
pub(crate) mod html;
pub(crate) mod inflate;
pub(crate) mod polyglot;
pub(crate) mod rollup;
pub(crate) mod sourcemap;
pub(crate) mod wasm;
pub(crate) mod webext;
pub(crate) mod zip;

#[cfg(test)]
mod tests;
