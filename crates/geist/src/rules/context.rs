//! Rule selection and severity overrides.

use std::collections::{HashMap, HashSet};

use schema::finding::Severity;

use super::meta::{RULES, RuleMeta, find_rule};

#[derive(Debug, Clone, Default)]
pub struct RuleSettings {
    only: Option<HashSet<String>>,
    disabled: HashSet<String>,
    severity: HashMap<String, Severity>,
}

impl RuleSettings {
    /// All rules enabled at their default severities.
    #[must_use]
    pub fn all() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_enabled(&self, id: &str) -> bool {
        if let Some(only) = &self.only
            && !only.contains(id)
        {
            return false;
        }
        !self.disabled.contains(id)
    }

    #[must_use]
    pub fn severity(&self, id: &str) -> Option<Severity> {
        self.severity.get(id).copied()
    }

    pub fn only_rule(&mut self, id: impl Into<String>) {
        self.only.get_or_insert_with(HashSet::new).insert(id.into());
    }

    pub fn disable(&mut self, id: impl Into<String>) {
        self.disabled.insert(id.into());
    }

    pub fn set_severity(&mut self, id: impl Into<String>, severity: Severity) {
        self.severity.insert(id.into(), severity);
    }

    /// Returns unknown IDs in configuration order.
    #[must_use]
    pub fn unknown_ids(&self) -> Vec<String> {
        let mut unknown = Vec::new();
        if let Some(only) = &self.only {
            unknown.extend(only.iter().filter(|id| find_rule(id).is_none()).cloned());
        }
        unknown.extend(
            self.disabled
                .iter()
                .filter(|id| find_rule(id).is_none())
                .cloned(),
        );
        unknown.extend(
            self.severity
                .keys()
                .filter(|id| find_rule(id).is_none())
                .cloned(),
        );
        unknown.sort();
        unknown.dedup();
        unknown
    }

    pub fn enabled_rules(&self) -> impl Iterator<Item = &'static RuleMeta> {
        RULES.iter().filter(|rule| self.is_enabled(rule.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_and_disable_compose() {
        let mut settings = RuleSettings::all();
        settings.only_rule("sec/code-injection");
        settings.only_rule("sec/sql-injection");
        settings.disable("sec/sql-injection");
        assert!(settings.is_enabled("sec/code-injection"));
        assert!(!settings.is_enabled("sec/sql-injection"));
        assert!(!settings.is_enabled("sec/weak-crypto"));
    }
}
