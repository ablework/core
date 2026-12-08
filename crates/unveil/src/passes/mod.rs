//! Single-pass and multi-pass AST deobfuscation transforms.

pub(crate) mod analysis_simplify;
pub(crate) mod antidebug;
pub(crate) mod cfg_dom;
pub(crate) mod cfg_structurer;
pub(crate) mod cfg_unflatten;
pub(crate) mod const_pool;
pub(crate) mod cps_vm;
pub(crate) mod dead;
pub(crate) mod dispatch;
pub(crate) mod inline;
pub(crate) mod mba;
pub(crate) mod mba_egraph;
pub(crate) mod merge_object_assignments;
pub(crate) mod propagate;
pub(crate) mod unflatten;
pub(crate) mod unicode_names;
pub(crate) mod unicode_stego;
pub(crate) mod unmask;
pub(crate) mod unpack;
pub(crate) mod untranspile;
pub(crate) mod vm;
pub(crate) mod with_desugar;
pub(crate) mod wrappers;

#[cfg(test)]
mod tests;
