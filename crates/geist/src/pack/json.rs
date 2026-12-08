//! JSON manifest parser and pretty serializer for `RulePack`.

use super::{PackError, RulePack};

pub fn parse_json(input: &str) -> Result<RulePack, PackError> {
    Ok(serde_json::from_str(input)?)
}

pub fn format_json(pack: &RulePack) -> Result<String, PackError> {
    Ok(serde_json::to_string_pretty(pack)?)
}
