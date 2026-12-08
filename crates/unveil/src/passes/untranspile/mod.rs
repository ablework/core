//! Reverses compiler/transpiler lowerings (ESNext -> ES5) back to idiomatic
//! modern JavaScript and JSX.

pub(crate) mod async_await;
pub(crate) mod es6_class;
pub(crate) mod helpers;
pub(crate) mod jsx;
pub(crate) mod nullish;
pub(crate) mod optional_chaining;
pub(crate) mod spread_params;
pub(crate) mod ts_enum;

use crate::edits::Edit;
use crate::profiles::ProfileSet;
use crate::transform::Stats;
use prism::SyntaxUnit;

pub fn run(
    unit: &SyntaxUnit<'_, '_>,
    edits: &mut Vec<Edit>,
    stats: &mut Stats,
    profiles: ProfileSet,
) {
    let before_outer = edits.len();
    async_await::run(unit, edits, stats);
    es6_class::run(unit, edits, stats);
    ts_enum::run(unit, edits, stats);
    // Avoid mixing whole-body slice rewrites from `async_await`/`es6_class`
    // with fine-grained inner edits in the same pass iteration; fixpoint
    // converges inner expressions on the next iteration cleanly.
    if edits.len() > before_outer {
        return;
    }
    spread_params::run(unit, edits, stats);
    optional_chaining::run(unit, edits, stats);
    nullish::run(unit, edits, stats);
    if profiles.react {
        jsx::run(unit, edits, stats);
    }
}
