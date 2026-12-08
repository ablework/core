//! Secret detection heuristics for literals and public environment variables.

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};

use prism::ast_util::string_value;

const SECRET_TOKENS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "credential",
    "credentials",
];
const SECRET_PAIRS: &[(&str, &str)] = &[
    ("api", "key"),
    ("access", "key"),
    ("private", "key"),
    ("client", "secret"),
    ("auth", "token"),
    ("bearer", "token"),
    ("refresh", "token"),
    ("session", "token"),
    ("signing", "key"),
    ("encryption", "key"),
    ("jwt", "secret"),
    ("database", "password"),
    ("db", "password"),
    ("smtp", "password"),
    ("webhook", "secret"),
    ("stripe", "secret"),
    ("github", "token"),
];
const NAME_EXCLUSIONS: &[&str] = &[
    "name",
    "type",
    "url",
    "uri",
    "path",
    "header",
    "field",
    "prefix",
    "suffix",
    "length",
    "count",
    "expiry",
    "expires",
    "ttl",
    "enabled",
    "disabled",
    "algorithm",
    "format",
    "storage",
    "parser",
    "index",
    "label",
    "hint",
    "placeholder",
    "hash",
    "digest",
    "salt",
];
const PLACEHOLDER_VALUES: &[&str] = &[
    "example",
    "sample",
    "dummy",
    "placeholder",
    "changeme",
    "change-me",
    "replace",
    "your-",
    "your_",
    "not-a-secret",
    "notasecret",
    "redacted",
    "todo",
    "fake",
    "test-secret",
    "test-token",
    "xxxxxxxx",
    "********",
    "........",
];

/// Returns a finding span and message when `name` looks secret-like and `value` looks like
/// a committed credential.
#[must_use]
pub fn hardcoded_secret(name: &str, value: &Expression<'_>) -> Option<(Span, String)> {
    if !sensitive_name(name) {
        return None;
    }
    let literal = static_literal(value)?;
    if !looks_like_secret(&literal) {
        return None;
    }
    let span = value.span();
    Some((
        span,
        format!(
            "`{name}` is assigned a hardcoded value that looks like a credential; \
             move it to a secret manager or environment variable"
        ),
    ))
}

/// Returns the public environment variable name when it contains a secret-like suffix.
#[must_use]
pub fn public_env_secret(canonical: &str) -> Option<String> {
    let env_name = canonical
        .strip_prefix("process.env.")
        .or_else(|| canonical.strip_prefix("import.meta.env."))?;
    let prefixes = [
        "NEXT_PUBLIC_",
        "VITE_",
        "REACT_APP_",
        "EXPO_PUBLIC_",
        "PUBLIC_",
        "NUXT_PUBLIC_",
        "GATSBY_",
        "ASTRO_PUBLIC_",
    ];
    let suffix = prefixes
        .iter()
        .find_map(|prefix| env_name.strip_prefix(prefix))?;
    if sensitive_name(suffix) {
        Some(env_name.to_owned())
    } else {
        None
    }
}

/// Returns `true` when a name decomposes into credential-related words.
#[must_use]
pub fn sensitive_name(name: &str) -> bool {
    let tokens = name_tokens(name);
    if tokens.is_empty() {
        return false;
    }
    if tokens
        .iter()
        .any(|token| NAME_EXCLUSIONS.contains(&token.as_str()))
    {
        return false;
    }
    if tokens
        .iter()
        .any(|token| SECRET_TOKENS.contains(&token.as_str()))
    {
        return true;
    }
    tokens.windows(2).any(|window| {
        SECRET_PAIRS
            .iter()
            .any(|(first, second)| window[0] == *first && window[1] == *second)
    })
}

fn name_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut previous_is_lower_or_digit = false;
    for character in name.chars() {
        if !character.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            previous_is_lower_or_digit = false;
            continue;
        }
        if character.is_uppercase() && previous_is_lower_or_digit && !current.is_empty() {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        current.push(character);
        previous_is_lower_or_digit = character.is_lowercase() || character.is_ascii_digit();
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

fn static_literal(expression: &Expression<'_>) -> Option<String> {
    let value = string_value(expression)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_owned())
}

fn looks_like_secret(value: &str) -> bool {
    if value.len() < 12 {
        return false;
    }
    if value.contains("${") || value.starts_with('<') || value.starts_with("process.env") {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if PLACEHOLDER_VALUES
        .iter()
        .any(|placeholder| lower.contains(placeholder))
    {
        return false;
    }
    if (lower.starts_with("http://") || lower.starts_with("https://")) && !value.contains('@') {
        return false;
    }
    let distinct = value
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len();
    if distinct < 8 {
        return false;
    }
    // Long random-looking keys clear a lower bar; shorter values must be more entropic.
    if value.len() >= 20 {
        return entropy(value) >= 2.4;
    }
    entropy(value) >= 3.0
}

fn entropy(value: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    for character in value.chars() {
        *counts.entry(character).or_insert(0usize) += 1;
    }
    let length = value.chars().count() as f64;
    counts
        .values()
        .map(|count| {
            let probability = *count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_secret_names_without_flagging_metadata() {
        assert!(sensitive_name("apiKey"));
        assert!(sensitive_name("STRIPE_SECRET"));
        assert!(sensitive_name("authToken"));
        assert!(!sensitive_name("tokenCount"));
        assert!(!sensitive_name("passwordHash"));
        assert!(!sensitive_name("monkey"));
    }

    #[test]
    fn filters_placeholders() {
        assert!(!looks_like_secret("your-api-key-here"));
        assert!(!looks_like_secret("ghp_exampleexampleexampleexample"));
        assert!(looks_like_secret("sk_live_51H8xQ2eZvKYlo2C9mNpQrStU")); // rules:allow-secret
        assert!(looks_like_secret("wJalrXUtnFEMI/K7MDENG/bPxRfiCYz9Q2vLm"));
    }

    #[test]
    fn public_env_requires_secret_suffix() {
        assert_eq!(
            public_env_secret("process.env.NEXT_PUBLIC_STRIPE_SECRET").as_deref(),
            Some("NEXT_PUBLIC_STRIPE_SECRET")
        );
        assert!(public_env_secret("process.env.NEXT_PUBLIC_API_URL").is_none());
        assert!(public_env_secret("process.env.DATABASE_URL").is_none());
    }
}
