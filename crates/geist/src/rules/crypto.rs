//! Cryptographic misuse checks.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};

use prism::{
    ast_util::{
        argument_expression, first_argument, object_has_property, object_property, string_value,
    },
    bindings::ModuleBindings,
};

#[must_use]
pub fn weak_crypto(canonical: &str, call: &CallExpression<'_>) -> Option<(String, String)> {
    let last = last_segment(canonical);
    let algorithm = first_argument(&call.arguments).and_then(string_value)?;
    let normalized = algorithm
        .to_ascii_lowercase()
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>();
    let crypto_like = canonical.contains("crypto")
        || matches!(
            last,
            "createHash"
                | "createHmac"
                | "createCipheriv"
                | "createDecipheriv"
                | "createCipher"
                | "createDecipher"
        );
    if !crypto_like {
        return None;
    }

    let weak = match last {
        "createHash" | "createHmac" => {
            matches!(normalized.as_str(), "md4" | "md5" | "sha1" | "ripemd160")
        }
        "createCipher" | "createDecipher" => true,
        "createCipheriv" | "createDecipheriv" => {
            normalized.contains("des")
                || normalized.contains("rc4")
                || normalized.contains("rc2")
                || normalized.contains("blowfish")
                || normalized.starts_with("bf")
                || normalized.contains("ecb")
        }
        _ => false,
    };
    weak.then(|| {
        (
            format!(
                "`{last}` uses weak cryptographic algorithm `{algorithm}`; \
                 it is unsuitable for security-sensitive use"
            ),
            "Use SHA-256 or stronger for integrity, AES-GCM for encryption, and avoid ECB mode."
                .to_owned(),
        )
    })
}

#[must_use]
pub fn jwt_missing_algorithms(canonical: &str, call: &CallExpression<'_>) -> bool {
    let lower = canonical.to_ascii_lowercase();
    if last_segment(canonical) != "verify"
        || !(lower.contains("jwt") || lower.contains("jsonwebtoken"))
    {
        return false;
    }
    match call.arguments.get(2).and_then(argument_expression) {
        None => true,
        Some(Expression::ObjectExpression(options)) => !object_has_property(options, "algorithms"),
        // An options variable may contain an allowlist; do not guess.
        Some(_) => false,
    }
}

/// Detects `{ rejectUnauthorized: false }` in TLS or HTTP client options.
#[must_use]
pub fn insecure_tls_option(object: &ObjectExpression<'_>) -> Option<(Span, String)> {
    let value = object_property(object, "rejectUnauthorized")?;
    let Expression::BooleanLiteral(literal) = value else {
        return None;
    };
    (!literal.value).then(|| {
        (
            object.span,
            "TLS certificate verification is disabled with `rejectUnauthorized: false`".to_owned(),
        )
    })
}

/// Detects assignment of `0` to the process-wide TLS verification guard.
#[must_use]
pub fn insecure_tls_assignment(assignment: &AssignmentExpression<'_>) -> Option<(Span, String)> {
    let target = match &assignment.left {
        AssignmentTarget::AssignmentTargetIdentifier(identifier) => identifier.name.as_str(),
        AssignmentTarget::StaticMemberExpression(member) => member.property.name.as_str(),
        AssignmentTarget::ComputedMemberExpression(member) => {
            let name = string_value(&member.expression)?;
            return guard_is_disabled(&name, assignment);
        }
        _ => return None,
    };
    guard_is_disabled(target, assignment)
}

fn guard_is_disabled(name: &str, assignment: &AssignmentExpression<'_>) -> Option<(Span, String)> {
    if name != "NODE_TLS_REJECT_UNAUTHORIZED" {
        return None;
    }
    let disabled = match &assignment.right {
        Expression::StringLiteral(literal) => literal.value.as_str() == Some("0"),
        Expression::NumericLiteral(literal) => literal.value == 0.0,
        _ => false,
    };
    disabled.then(|| {
        (
            assignment.span,
            "`NODE_TLS_REJECT_UNAUTHORIZED=0` disables certificate verification process-wide"
                .to_owned(),
        )
    })
}

/// Flags a security-sensitive variable initialized from `Math.random()`.
#[must_use]
pub fn weak_random_assignment(
    name: &str,
    value: &Expression<'_>,
    bindings: &ModuleBindings,
) -> Option<(Span, String)> {
    if !is_security_sensitive_name(name) {
        return None;
    }
    contains_math_random(value, bindings).then(|| {
        (
            value.span(),
            format!(
                "`{name}` is generated with `Math.random()`, which is predictable and unsuitable \
                 for security-sensitive values"
            ),
        )
    })
}

fn contains_math_random(expression: &Expression<'_>, bindings: &ModuleBindings) -> bool {
    let mut visitor = MathRandomVisitor {
        bindings,
        found: false,
    };
    visitor.visit_expression(expression);
    visitor.found
}

struct MathRandomVisitor<'a> {
    bindings: &'a ModuleBindings,
    found: bool,
}

impl<'a> Visit<'a> for MathRandomVisitor<'_> {
    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if self.bindings.canonical_expr(&call.callee).as_deref() == Some("Math.random") {
            self.found = true;
        }
        walk::walk_call_expression(self, call);
    }
}

/// Flags equality comparisons involving secret-like values.
#[must_use]
pub fn timing_unsafe_compare(binary: &BinaryExpression<'_>) -> Option<(Span, String)> {
    if !matches!(
        binary.operator,
        BinaryOperator::Equality
            | BinaryOperator::Inequality
            | BinaryOperator::StrictEquality
            | BinaryOperator::StrictInequality
    ) {
        return None;
    }
    // Comparing against a literal is a fixed-value check, not a secret comparison.
    if is_literal(&binary.left) || is_literal(&binary.right) {
        return None;
    }
    let name = sensitive_expression_name(&binary.left)
        .or_else(|| sensitive_expression_name(&binary.right))?;
    Some((
        binary.span,
        format!(
            "`{name}` is compared with `{}`; use a constant-time comparison to avoid timing leaks",
            binary.operator.as_str()
        ),
    ))
}

fn sensitive_expression_name(expression: &Expression<'_>) -> Option<String> {
    let name = match expression {
        Expression::Identifier(identifier) => identifier.name.to_string(),
        Expression::StaticMemberExpression(member) => member.property.name.to_string(),
        Expression::ComputedMemberExpression(member) => string_value(&member.expression)?,
        Expression::ParenthesizedExpression(paren) => {
            return sensitive_expression_name(&paren.expression);
        }
        Expression::TSAsExpression(ts) => return sensitive_expression_name(&ts.expression),
        Expression::TSNonNullExpression(ts) => return sensitive_expression_name(&ts.expression),
        Expression::TSSatisfiesExpression(ts) => return sensitive_expression_name(&ts.expression),
        Expression::TSTypeAssertion(ts) => return sensitive_expression_name(&ts.expression),
        _ => return None,
    };
    is_security_sensitive_name(&name).then_some(name)
}

fn is_security_sensitive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "otp",
        "nonce",
        "salt",
        "csrf",
        "session",
        "apikey",
        "api_key",
        "auth",
        "signature",
        "digest",
        "hmac",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_literal(expression: &Expression<'_>) -> bool {
    matches!(
        expression,
        Expression::StringLiteral(_)
            | Expression::NumericLiteral(_)
            | Expression::BigIntLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_)
            | Expression::RegExpLiteral(_)
            | Expression::TemplateLiteral(_)
            | Expression::ArrayExpression(_)
            | Expression::ObjectExpression(_)
    )
}

fn last_segment(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::rules::{RuleSettings, run};

    #[test]
    fn flags_md5_and_missing_jwt_algorithms() {
        let source = r#"
            import crypto from "node:crypto";
            import jwt from "jsonwebtoken";
            crypto.createHash("md5");
            jwt.verify(token, secret);
            jwt.verify(token, secret, { algorithms: ["HS256"] });
        "#;
        let mut hits = Vec::new();
        prism::analyze_file(Path::new("test.js"), source, |unit| {
            hits = run(unit, &RuleSettings::all());
        });
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.rule_id == "sec/weak-crypto")
                .count(),
            1
        );
        assert_eq!(
            hits.iter()
                .filter(|hit| hit.rule_id == "sec/jwt-missing-algorithms")
                .count(),
            1
        );
    }

    #[test]
    fn flags_tls_randomness_and_timing_misuse() {
        let source = r#"
            import https from "node:https";
            const sessionToken = Math.random().toString(36);
            https.request(url, { rejectUnauthorized: false });
            process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
            if (providedToken === expectedToken) { grant(); }
        "#;
        let mut hits = Vec::new();
        prism::analyze_file(Path::new("test.js"), source, |unit| {
            hits = run(unit, &RuleSettings::all());
        });
        let count = |rule: &str| hits.iter().filter(|hit| hit.rule_id == rule).count();
        assert_eq!(count("sec/weak-random"), 1, "{hits:#?}");
        assert_eq!(count("sec/insecure-tls"), 2, "{hits:#?}");
        assert_eq!(count("sec/timing-unsafe-compare"), 1, "{hits:#?}");
    }
}
