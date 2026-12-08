//! Readability, renaming, reprinting, post-codegen formatting, and audit helpers.

pub(crate) mod audit;
pub(crate) mod deminify;
pub(crate) mod doc;
pub(crate) mod post_codegen;
pub(crate) mod pretty;
pub(crate) mod rename;

#[cfg(test)]
mod tests;
