//! Injection, network, redirect, and prototype-pollution sinks.

use oxc_ast::ast::*;
use oxc_span::Span;

use prism::{
    ast_util::{argument_expression, first_argument, object_option_is_true, string_value},
    bindings::ModuleBindings,
    taint::TaintFacts,
};

type Hit = Option<(Span, String)>;

/// Dynamic code execution: eval, Function, string timers, dynamic require/import, and VM APIs.
#[must_use]
pub fn code_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical);
    let lower = last.to_ascii_lowercase();
    if last == "eval"
        && matches!(
            canonical,
            "eval" | "window.eval" | "globalThis.eval" | "global.eval"
        )
    {
        return Some((
            call.span,
            "`eval` executes attacker-controlled code if any argument is user-controlled"
                .to_owned(),
        ));
    }
    if last == "Function"
        && matches!(
            canonical,
            "Function" | "window.Function" | "globalThis.Function" | "global.Function"
        )
    {
        return Some((
            call.span,
            "`Function` compiles a string into executable code".to_owned(),
        ));
    }
    if matches!(lower.as_str(), "settimeout" | "setinterval")
        && let Some(argument) = first_argument(&call.arguments)
        && (string_value(argument).is_some() || taint.is_tainted(argument, bindings))
    {
        return Some((
            call.span,
            format!("`{last}` is called with a string, which is executed as code"),
        ));
    }
    if (last == "require" || canonical == "require")
        && first_argument(&call.arguments).is_some_and(|arg| taint.is_tainted(arg, bindings))
    {
        return Some((
            call.span,
            "A dynamically computed `require` target can load attacker-selected code".to_owned(),
        ));
    }
    if has_segment(canonical, "vm")
        && matches!(
            lower.as_str(),
            "runinnewcontext" | "runinthiscontext" | "runincontext" | "compilefunction"
        )
        && first_argument(&call.arguments).is_some_and(|arg| taint.is_tainted(arg, bindings))
    {
        return Some((
            call.span,
            "User input is evaluated by a Node.js `vm` API".to_owned(),
        ));
    }
    None
}

#[must_use]
pub fn new_code_injection(
    new_expression: &NewExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical);
    if last == "Function"
        && matches!(
            canonical,
            "Function" | "window.Function" | "globalThis.Function" | "global.Function"
        )
    {
        return Some((
            new_expression.span,
            "`new Function` compiles a string into executable code".to_owned(),
        ));
    }
    if last == "Script"
        && has_segment(canonical, "vm")
        && first_argument(&new_expression.arguments)
            .is_some_and(|argument| taint.is_tainted(argument, bindings))
    {
        return Some((
            new_expression.span,
            "User input is compiled into a `vm.Script`".to_owned(),
        ));
    }
    None
}

#[must_use]
pub fn command_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical);
    let lower = last.to_ascii_lowercase();
    let child_process = has_segment(canonical, "child_process");
    let first_tainted = || {
        first_argument(&call.arguments).is_some_and(|argument| taint.is_tainted(argument, bindings))
    };
    let any_tainted = || {
        call.arguments
            .iter()
            .filter_map(argument_expression)
            .any(|argument| taint.is_tainted(argument, bindings))
    };

    if child_process && matches!(lower.as_str(), "exec" | "execsync") && first_tainted() {
        return Some((
            call.span,
            "Request data is interpolated into a shell command executed by `child_process`"
                .to_owned(),
        ));
    }
    if child_process
        && matches!(
            lower.as_str(),
            "spawn" | "spawnsync" | "execfile" | "execfilesync" | "fork"
        )
        && shell_true(call)
        && any_tainted()
    {
        return Some((
            call.span,
            "Request data reaches a `child_process` call with `shell: true`".to_owned(),
        ));
    }
    if (lower == "execcommand" || (has_segment(canonical, "execa") && lower == "command"))
        && first_tainted()
    {
        return Some((
            call.span,
            "Request data is used as an `execa` shell command".to_owned(),
        ));
    }
    if has_segment(canonical, "shelljs") && lower == "exec" && first_tainted() {
        return Some((
            call.span,
            "Request data is executed by `shelljs.exec`".to_owned(),
        ));
    }
    None
}

/// `shell: true` in a process API options object, independent of taint.
#[must_use]
pub fn shell_true(call: &CallExpression<'_>) -> bool {
    call.arguments
        .iter()
        .filter_map(argument_expression)
        .any(|argument| match argument {
            Expression::ObjectExpression(options) => object_option_is_true(options, "shell"),
            _ => false,
        })
}

#[must_use]
pub fn shell_true_hit(call: &CallExpression<'_>, canonical: &str) -> Hit {
    if !(has_segment(canonical, "child_process") || has_segment(canonical, "execa")) {
        return None;
    }
    shell_true(call).then(|| {
        (
            call.span,
            format!(
                "`{}` enables `shell: true`, so command arguments are interpreted by the shell",
                last_segment(canonical)
            ),
        )
    })
}

#[must_use]
pub fn sql_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let lower = last_segment(canonical).to_ascii_lowercase();
    let normalized = lower.trim_start_matches('$');
    let unsafe_sink = matches!(normalized, "queryrawunsafe" | "executerawunsafe" | "unsafe");
    let generic_sink = matches!(
        normalized,
        "query" | "execute" | "raw" | "prepare" | "all" | "one" | "any" | "many"
    );
    let database_like = [
        "db",
        "sql",
        "mysql",
        "postgres",
        "postgresql",
        "pg",
        "knex",
        "prisma",
        "sequelize",
        "pool",
        "connection",
        "client",
        "database",
        "datasource",
        "sqlite",
        "oracledb",
        "mssql",
        "typeorm",
        "drizzle",
    ]
    .iter()
    .any(|segment| has_segment(canonical, segment));
    if !unsafe_sink && !(generic_sink && database_like) {
        return None;
    }
    first_argument(&call.arguments)
        .is_some_and(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is concatenated or interpolated into a SQL statement".to_owned(),
            )
        })
}

/// NoSQL selector/update injection in MongoDB-like clients.
#[must_use]
pub fn nosql_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    let sink = matches!(
        last.as_str(),
        "find"
            | "findone"
            | "findbyid"
            | "updateone"
            | "updatemany"
            | "deleteone"
            | "deletemany"
            | "replaceone"
            | "aggregate"
            | "countdocuments"
            | "distinct"
            | "bulkwrite"
            | "findoneandupdate"
            | "findoneanddelete"
    );
    if !sink {
        return None;
    }
    let database_like = ["db", "mongo", "mongoose", "collection", "repository"]
        .iter()
        .any(|segment| has_segment(canonical, segment));
    if !database_like {
        return None;
    }
    first_argument(&call.arguments)
        .is_some_and(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is used as a NoSQL selector or update document; operator keys can \
                 alter the query"
                    .to_owned(),
            )
        })
}

/// Response-header injection through a tainted header name or value.
#[must_use]
pub fn header_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    if !matches!(
        last.as_str(),
        "setheader" | "writehead" | "header" | "append" | "set"
    ) {
        return None;
    }
    let response_like = ["res", "response", "reply"]
        .iter()
        .any(|segment| has_segment(canonical, segment));
    if !response_like {
        return None;
    }
    call.arguments
        .iter()
        .filter_map(argument_expression)
        .any(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is written to an HTTP response header; validate or encode it first"
                    .to_owned(),
            )
        })
}

/// XPath injection through a tainted expression.
#[must_use]
pub fn xpath_injection(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    if !matches!(last.as_str(), "select" | "select1" | "evaluate" | "compile") {
        return None;
    }
    let xpath_like = ["xpath", "xmldom", "libxml", "xpathselect"]
        .iter()
        .any(|segment| has_segment(canonical, segment));
    if !xpath_like {
        return None;
    }
    first_argument(&call.arguments)
        .is_some_and(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is interpolated into an XPath expression".to_owned(),
            )
        })
}

#[must_use]
pub fn path_traversal(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let lower = last_segment(canonical).to_ascii_lowercase();
    let fs_sink = matches!(
        lower.as_str(),
        "readfile"
            | "readfilesync"
            | "createreadstream"
            | "writefile"
            | "writefilesync"
            | "createwritestream"
            | "appendfile"
            | "appendfilesync"
            | "open"
            | "opensync"
            | "unlink"
            | "unlinksync"
            | "rm"
            | "rmsync"
            | "stat"
            | "lstat"
            | "readdir"
            | "readdirsync"
            | "opendir"
            | "sendfile"
            | "download"
    );
    if !fs_sink {
        return None;
    }
    if !(has_segment(canonical, "fs") || matches!(lower.as_str(), "sendfile" | "download")) {
        return None;
    }
    first_argument(&call.arguments)
        .is_some_and(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is used as a filesystem path, which can escape the intended directory"
                    .to_owned(),
            )
        })
}

#[must_use]
pub fn ssrf(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    let fetch_like = canonical == "fetch"
        || matches!(last.as_str(), "$fetch" | "ofetch")
        || has_segment(canonical, "node-fetch");
    let http_client = [
        "axios",
        "got",
        "ky",
        "superagent",
        "http",
        "https",
        "undici",
        "needle",
        "request",
    ]
    .iter()
    .any(|segment| has_segment(canonical, segment));
    let url_method = matches!(
        last.as_str(),
        "get" | "post" | "put" | "patch" | "delete" | "head" | "request" | "fetch"
    );
    let client_callable = matches!(last.as_str(), "axios" | "got" | "ky" | "superagent");
    if !(fetch_like || (http_client && (url_method || client_callable))) {
        return None;
    }
    first_argument(&call.arguments)
        .is_some_and(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data controls an outbound HTTP destination (SSRF)".to_owned(),
            )
        })
}

#[must_use]
pub fn open_redirect(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    let redirect = last == "redirect"
        || last == "navigate"
        || (matches!(last.as_str(), "push" | "replace")
            && (has_segment(canonical, "router")
                || has_segment(canonical, "history")
                || has_segment(canonical, "navigation")));
    if !redirect {
        return None;
    }
    call.arguments
        .iter()
        .filter_map(argument_expression)
        .any(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is used as a redirect destination, enabling open redirects"
                    .to_owned(),
            )
        })
}

/// Deep-merge and Object.assign sinks that can pollute Object.prototype.
#[must_use]
pub fn prototype_pollution_call(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let last = last_segment(canonical).to_ascii_lowercase();
    let merge_like = canonical == "Object.assign"
        || matches!(
            last.as_str(),
            "merge" | "mergewith" | "defaultsdeep" | "set" | "setwith"
        ) && (canonical == "merge"
            || has_segment(canonical, "lodash")
            || has_segment(canonical, "deepmerge")
            || has_segment(canonical, "just-merge"));
    if !merge_like {
        return None;
    }
    let tainted_source = call
        .arguments
        .iter()
        .skip(1)
        .filter_map(argument_expression)
        .any(|argument| taint.is_tainted(argument, bindings));
    tainted_source.then(|| {
        (
            call.span,
            "Request-controlled keys are merged into an existing object, which can pollute prototypes"
                .to_owned(),
        )
    })
}

/// Assignment through a user-controlled or dangerous property key.
#[must_use]
pub fn prototype_pollution_assignment(
    assignment: &AssignmentExpression<'_>,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    match &assignment.left {
        AssignmentTarget::ComputedMemberExpression(member) => {
            if property_key_from_expression(&member.expression)
                .as_deref()
                .is_some_and(|key| matches!(key, "__proto__" | "constructor" | "prototype"))
            {
                return Some((
                    member.span,
                    "Assignment to a prototype-sensitive property name can pollute object prototypes"
                        .to_owned(),
                ));
            }
            taint.is_tainted(&member.expression, bindings).then(|| {
                (
                    member.span,
                    "A request-controlled property key is written to an object; \
                     reject `__proto__`, `constructor`, and `prototype`"
                        .to_owned(),
                )
            })
        }
        AssignmentTarget::StaticMemberExpression(member) => {
            if matches!(
                member.property.name.as_str(),
                "__proto__" | "constructor" | "prototype"
            ) {
                Some((
                    member.span,
                    format!(
                        "Assignment to `{}` can pollute object prototypes",
                        member.property.name
                    ),
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[must_use]
pub fn dangerous_html_call(
    call: &CallExpression<'_>,
    canonical: &str,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let lower = last_segment(canonical).to_ascii_lowercase();
    let html_sink = match lower.as_str() {
        "insertadjacenthtml" | "html" => true,
        "write" | "writeln" => has_segment(canonical, "document"),
        _ => false,
    };
    if !html_sink {
        return None;
    }
    call.arguments
        .iter()
        .filter_map(argument_expression)
        .any(|argument| taint.is_tainted(argument, bindings))
        .then(|| {
            (
                call.span,
                "Request data is written through an HTML sink without framework escaping"
                    .to_owned(),
            )
        })
}

#[must_use]
pub fn dangerous_html_assignment(
    assignment: &AssignmentExpression<'_>,
    taint: &TaintFacts,
    bindings: &ModuleBindings,
) -> Hit {
    let property = match &assignment.left {
        AssignmentTarget::StaticMemberExpression(member) => Some(member.property.name.to_string()),
        AssignmentTarget::ComputedMemberExpression(member) => {
            property_key_from_expression(&member.expression)
        }
        _ => None,
    };
    let property = property?;
    if !matches!(property.as_str(), "innerHTML" | "outerHTML" | "srcdoc") {
        return None;
    }
    taint.is_tainted(&assignment.right, bindings).then(|| {
        (
            assignment.span,
            format!("Request data is assigned to `{property}`, enabling DOM XSS"),
        )
    })
}

fn property_key_from_expression(expression: &Expression<'_>) -> Option<String> {
    match expression {
        Expression::StringLiteral(literal) => literal.value.as_str().map(ToOwned::to_owned),
        Expression::TemplateLiteral(template) if template.expressions.is_empty() => Some(
            template
                .quasis
                .iter()
                .map(|quasi| quasi.value.raw.as_str())
                .collect(),
        ),
        _ => None,
    }
}

#[must_use]
pub fn last_segment(path: &str) -> &str {
    path.rsplit('.').next().unwrap_or(path)
}

#[must_use]
pub fn has_segment(path: &str, needle: &str) -> bool {
    path.split(['.', '/']).any(|segment| segment == needle)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::rules::{RuleSettings, run};

    #[test]
    fn finds_tainted_command_sql_and_ssrf_sinks() {
        let source = r#"
            import { exec } from "node:child_process";
            import fs from "node:fs";
            export function handler(req) {
                exec(`tar -cf ${req.query.name}.tar .`);
                db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
                fs.readFile(req.query.file, () => {});
                fetch(req.query.url);
            }
        "#;
        let mut hits = Vec::new();
        prism::analyze_file(Path::new("test.ts"), source, |unit| {
            hits = run(unit, &RuleSettings::all());
        });
        for rule in [
            "sec/command-injection",
            "sec/sql-injection",
            "sec/path-traversal",
            "sec/ssrf",
        ] {
            assert!(
                hits.iter().any(|hit| hit.rule_id == rule),
                "missing {rule}: {hits:#?}"
            );
        }
    }

    #[test]
    fn ignores_literals_and_parameterized_queries() {
        let source = r#"
            import { execFile } from "node:child_process";
            execFile("git", ["status"]);
            db.query("SELECT * FROM users WHERE id = ?", [id]);
            fetch("https://example.com");
        "#;
        let mut hits = Vec::new();
        prism::analyze_file(Path::new("test.ts"), source, |unit| {
            hits = run(unit, &RuleSettings::all());
        });
        assert!(hits.is_empty(), "{hits:#?}");
    }

    #[test]
    fn finds_nosql_header_and_xpath_injection() {
        let source = r#"
            db.users.findOne({ owner: req.query.owner });
            res.setHeader("X-Trace", req.query.trace);
            xpath.select(req.query.expression, document);
        "#;
        let mut hits = Vec::new();
        prism::analyze_file(Path::new("test.js"), source, |unit| {
            hits = run(unit, &RuleSettings::all());
        });
        for rule in [
            "sec/nosql-injection",
            "sec/header-injection",
            "sec/xpath-injection",
        ] {
            assert!(
                hits.iter().any(|hit| hit.rule_id == rule),
                "missing {rule}: {hits:#?}"
            );
        }
    }
}
