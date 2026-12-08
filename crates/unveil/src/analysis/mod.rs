//! Static inspection, module naming, purity, and CFG/target analysis helpers.

pub(crate) mod datalog;
pub(crate) mod domain;
pub(crate) mod inspect;
pub(crate) mod name;
pub(crate) mod path;
pub(crate) mod purity_expr;
pub(crate) mod smt;
pub(crate) mod ssa;
pub(crate) mod vendor_splice;

#[cfg(test)]
mod tests;
