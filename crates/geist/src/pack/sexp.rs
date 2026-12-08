//! Pure-Rust Lisp/S-expression parser and pretty-printer for `.geist` rulepacks.

use std::fmt::Write as _;

use schema::finding::{Confidence, Severity};

use crate::env::RuntimeEnv;

use super::{
    PackError, PackRule, PackSanitizer, PackSource, PackTest, Predicate, RulePack,
    parse_vuln_class_str, vuln_class_slug,
};

#[derive(Debug, Clone)]
struct SexpNode {
    kind: SexpKind,
    line: usize,
    col: usize,
}

#[derive(Debug, Clone)]
enum SexpKind {
    List(Vec<SexpNode>),
    Str(String),
    Keyword(String),
    Symbol(String),
    Int(i64),
    Bool(bool),
}

pub fn parse_sexp(input: &str) -> Result<RulePack, PackError> {
    let nodes = tokenize_and_parse(input)?;
    if nodes.len() != 1 {
        let (line, col) = nodes.first().map_or((1, 1), |n| (n.line, n.col));
        return Err(PackError::Sexp {
            line,
            col,
            message: "expected exactly one top-level `(pack ...)` form".to_string(),
        });
    }
    decode_pack(&nodes[0])
}

#[must_use]
pub fn format_sexp(pack: &RulePack) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "(pack {}", quote_str(&pack.name));
    if pack.schema != 1 {
        let _ = writeln!(out, "  :schema {}", pack.schema);
    }
    if let Some(ref desc) = pack.description {
        let _ = writeln!(out, "  :description {}", quote_str(desc));
    }
    if let Some(rt) = pack.runtime {
        let _ = writeln!(out, "  :runtime {}", rt.as_str());
    }

    for src in &pack.sources {
        let _ = writeln!(
            out,
            "  (source {} :label {})",
            quote_str(&src.match_expr),
            quote_str(&src.label)
        );
    }

    for san in &pack.sanitizers {
        let classes = san
            .cleans
            .iter()
            .map(|c| vuln_class_slug(*c))
            .collect::<Vec<_>>()
            .join(" ");
        let _ = writeln!(
            out,
            "  (sanitizer {} :cleans ({classes}))",
            quote_str(&san.callee)
        );
    }

    for rule in &pack.rules {
        let _ = writeln!(out, "  (rule {}", quote_str(&rule.id));
        if let Some(ref title) = rule.title {
            let _ = writeln!(out, "    :title {}", quote_str(title));
        }
        let _ = writeln!(out, "    :severity {}", rule.severity);
        if rule.confidence != Confidence::High {
            let _ = writeln!(out, "    :confidence {}", rule.confidence);
        }
        if let Some(cls) = rule.class {
            let _ = writeln!(out, "    :class {}", vuln_class_slug(cls));
        }
        let _ = writeln!(out, "    :cwe {}", quote_str(&rule.cwe));
        if let Some(ref vrt) = rule.bugcrowd_vrt {
            let _ = writeln!(out, "    :vrt {}", quote_str(vrt));
        }
        if let Some(ref h1) = rule.hackerone_weakness {
            let _ = writeln!(out, "    :h1 {}", quote_str(h1));
        }
        if let Some(ref imp) = rule.impact {
            let _ = writeln!(out, "    :impact {}", quote_str(imp));
        }
        if let Some(ref rem) = rule.remediation {
            let _ = writeln!(out, "    :remediation {}", quote_str(rem));
        }
        let _ = writeln!(out, "    :when {}", format_predicate(&rule.when));
        let _ = writeln!(out, "    :message {})", quote_str(&rule.message));
    }

    for test in &pack.tests {
        let _ = writeln!(out, "  (test {}", quote_str(&test.name));
        if test.path != "pack-test.js" {
            let _ = writeln!(out, "    :path {}", quote_str(&test.path));
        }
        let _ = writeln!(out, "    :code {}", quote_str(&test.code));
        if !test.expect.is_empty() {
            let items = test
                .expect
                .iter()
                .map(|s| quote_str(s))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "    :expect ({items})");
        }
        if !test.forbid.is_empty() {
            let items = test
                .forbid
                .iter()
                .map(|s| quote_str(s))
                .collect::<Vec<_>>()
                .join(" ");
            let _ = writeln!(out, "    :forbid ({items})");
        }
        let _ = writeln!(out, "  )");
    }

    out.push_str(")\n");
    out
}

fn format_predicate(pred: &Predicate) -> String {
    match pred {
        Predicate::And { clauses } => {
            let inner = clauses
                .iter()
                .map(format_predicate)
                .collect::<Vec<_>>()
                .join(" ");
            format!("(and {inner})")
        }
        Predicate::Or { clauses } => {
            let inner = clauses
                .iter()
                .map(format_predicate)
                .collect::<Vec<_>>()
                .join(" ");
            format!("(or {inner})")
        }
        Predicate::Not { clause } => format!("(not {})", format_predicate(clause)),
        Predicate::Call { callee } => format!("(call {})", quote_str(callee)),
        Predicate::New { callee } => format!("(new {})", quote_str(callee)),
        Predicate::TaintedArg { arg_index, class } => match class {
            Some(c) => format!("(tainted-arg {arg_index} :class {})", vuln_class_slug(*c)),
            None => format!("(tainted-arg {arg_index})"),
        },
        Predicate::ArgLiteral { arg_index, equals } => {
            format!("(arg-literal {arg_index} {})", quote_str(equals))
        }
        Predicate::ArgRegex { arg_index, pattern } => {
            format!("(arg-regex {arg_index} {})", quote_str(pattern))
        }
        Predicate::ArgPropBool {
            arg_index,
            property,
            equals,
        } => {
            format!(
                "(arg-prop-bool {arg_index} {} {equals})",
                quote_str(property)
            )
        }
        Predicate::AssignProp { property } => format!("(assign-prop {})", quote_str(property)),
        Predicate::JsxAttr { name } => format!("(jsx-attr {})", quote_str(name)),
        Predicate::TaintedRhs { class } => match class {
            Some(c) => format!("(tainted-rhs :class {})", vuln_class_slug(*c)),
            None => "(tainted-rhs)".to_string(),
        },
        Predicate::SourceRegex { pattern } => format!("(source-regex {})", quote_str(pattern)),
    }
}

fn quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn decode_pack(node: &SexpNode) -> Result<RulePack, PackError> {
    let items = as_list(node)?;
    let head = items
        .first()
        .and_then(as_sym)
        .ok_or_else(|| err_at(node, "expected `(pack <name> ...)`"))?;
    if head != "pack" {
        return Err(err_at(node, format!("expected `pack`, found `{head}`")));
    }
    let name = items
        .get(1)
        .and_then(as_str)
        .ok_or_else(|| err_at(node, "expected pack name string after `pack`"))?
        .to_string();

    let mut pack = RulePack {
        schema: 1,
        name,
        description: None,
        runtime: None,
        sources: Vec::new(),
        sanitizers: Vec::new(),
        rules: Vec::new(),
        tests: Vec::new(),
    };

    let mut i = 2;
    while i < items.len() {
        let cur = &items[i];
        match &cur.kind {
            SexpKind::Keyword(kw) => {
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| err_at(cur, format!("missing value for :{kw}")))?;
                match kw.as_str() {
                    "schema" => {
                        pack.schema = as_int(val)? as u32;
                    }
                    "description" => {
                        pack.description = Some(expect_str(val, "description")?.to_string());
                    }
                    "runtime" => {
                        let raw = expect_sym_or_str(val)?;
                        pack.runtime = Some(raw.parse::<RuntimeEnv>().map_err(|m| err_at(val, m))?);
                    }
                    other => return Err(err_at(cur, format!("unknown pack keyword :{other}"))),
                }
                i += 2;
            }
            SexpKind::List(sub) => {
                let sub_head = sub
                    .first()
                    .and_then(as_sym)
                    .ok_or_else(|| err_at(cur, "expected form name"))?;
                match sub_head {
                    "source" => pack.sources.push(decode_source(cur, sub)?),
                    "sanitizer" => pack.sanitizers.push(decode_sanitizer(cur, sub)?),
                    "rule" => pack.rules.push(decode_rule(cur, sub)?),
                    "test" => pack.tests.push(decode_test(cur, sub)?),
                    other => return Err(err_at(cur, format!("unknown top-level form `{other}`"))),
                }
                i += 1;
            }
            _ => return Err(err_at(cur, "unexpected token inside `(pack ...)`")),
        }
    }

    Ok(pack)
}

fn decode_source(node: &SexpNode, items: &[SexpNode]) -> Result<PackSource, PackError> {
    let match_expr = items
        .get(1)
        .and_then(as_str)
        .ok_or_else(|| err_at(node, "expected source pattern string"))?
        .to_string();
    let mut label = "Custom manifest source".to_string();
    let mut i = 2;
    while i < items.len() {
        let kw = expect_keyword(&items[i])?;
        let val = items
            .get(i + 1)
            .ok_or_else(|| err_at(&items[i], format!("missing value for :{kw}")))?;
        match kw {
            "label" => label = expect_str(val, "label")?.to_string(),
            other => {
                return Err(err_at(
                    &items[i],
                    format!("unknown source keyword :{other}"),
                ));
            }
        }
        i += 2;
    }
    Ok(PackSource { match_expr, label })
}

fn decode_sanitizer(node: &SexpNode, items: &[SexpNode]) -> Result<PackSanitizer, PackError> {
    let callee = items
        .get(1)
        .and_then(as_str)
        .ok_or_else(|| err_at(node, "expected sanitizer callee string"))?
        .to_string();
    let mut cleans = Vec::new();
    let mut i = 2;
    while i < items.len() {
        let kw = expect_keyword(&items[i])?;
        let val = items
            .get(i + 1)
            .ok_or_else(|| err_at(&items[i], format!("missing value for :{kw}")))?;
        match kw {
            "cleans" => {
                for item in as_list(val)? {
                    let s = expect_sym_or_str(item)?;
                    cleans.push(parse_vuln_class_str(&s).map_err(|m| err_at(item, m))?);
                }
            }
            other => {
                return Err(err_at(
                    &items[i],
                    format!("unknown sanitizer keyword :{other}"),
                ));
            }
        }
        i += 2;
    }
    Ok(PackSanitizer { callee, cleans })
}

fn decode_rule(node: &SexpNode, items: &[SexpNode]) -> Result<PackRule, PackError> {
    let id = items
        .get(1)
        .and_then(as_str)
        .ok_or_else(|| err_at(node, "expected rule id string"))?
        .to_string();
    let mut title = None;
    let mut severity = None;
    let mut confidence = Confidence::High;
    let mut class = None;
    let mut cwe = "CWE-693".to_string();
    let mut cwe_name = None;
    let mut bugcrowd_vrt = None;
    let mut hackerone_weakness = None;
    let mut impact = None;
    let mut remediation = None;
    let mut message = None;
    let mut when = None;

    let mut i = 2;
    while i < items.len() {
        let kw = expect_keyword(&items[i])?;
        let val = items
            .get(i + 1)
            .ok_or_else(|| err_at(&items[i], format!("missing value for :{kw}")))?;
        match kw {
            "title" => title = Some(expect_str(val, "title")?.to_string()),
            "severity" => {
                let raw = expect_sym_or_str(val)?;
                severity = Some(
                    raw.parse::<Severity>()
                        .map_err(|m| err_at(val, m.to_string()))?,
                );
            }
            "confidence" => {
                let raw = expect_sym_or_str(val)?;
                confidence = parse_confidence(&raw).map_err(|m| err_at(val, m))?;
            }
            "class" => {
                let raw = expect_sym_or_str(val)?;
                class = Some(parse_vuln_class_str(&raw).map_err(|m| err_at(val, m))?);
            }
            "cwe" => cwe = expect_str(val, "cwe")?.to_string(),
            "cwe-name" => cwe_name = Some(expect_str(val, "cwe-name")?.to_string()),
            "vrt" | "bugcrowd-vrt" => bugcrowd_vrt = Some(expect_str(val, "vrt")?.to_string()),
            "h1" | "hackerone-weakness" => {
                hackerone_weakness = Some(expect_str(val, "h1")?.to_string())
            }
            "impact" => impact = Some(expect_str(val, "impact")?.to_string()),
            "remediation" => remediation = Some(expect_str(val, "remediation")?.to_string()),
            "message" => message = Some(expect_str(val, "message")?.to_string()),
            "when" => when = Some(decode_predicate(val)?),
            other => return Err(err_at(&items[i], format!("unknown rule keyword :{other}"))),
        }
        i += 2;
    }

    Ok(PackRule {
        id: id.clone(),
        title,
        severity: severity.ok_or_else(|| err_at(node, format!("rule '{id}' missing :severity")))?,
        confidence,
        class,
        cwe,
        cwe_name,
        bugcrowd_vrt,
        hackerone_weakness,
        impact,
        remediation,
        message: message.ok_or_else(|| err_at(node, format!("rule '{id}' missing :message")))?,
        when: when.ok_or_else(|| err_at(node, format!("rule '{id}' missing :when predicate")))?,
    })
}

fn decode_predicate(node: &SexpNode) -> Result<Predicate, PackError> {
    let items = as_list(node)?;
    let op = items
        .first()
        .and_then(as_sym)
        .ok_or_else(|| err_at(node, "expected predicate operator"))?;
    match op {
        "and" => Ok(Predicate::And {
            clauses: items[1..]
                .iter()
                .map(decode_predicate)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        "or" => Ok(Predicate::Or {
            clauses: items[1..]
                .iter()
                .map(decode_predicate)
                .collect::<Result<Vec<_>, _>>()?,
        }),
        "not" => {
            if items.len() != 2 {
                return Err(err_at(node, "`not` expects exactly 1 clause"));
            }
            Ok(Predicate::Not {
                clause: Box::new(decode_predicate(&items[1])?),
            })
        }
        "call" => Ok(Predicate::Call {
            callee: expect_str(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`call` expects callee string"))?,
                "callee",
            )?
            .to_string(),
        }),
        "new" => Ok(Predicate::New {
            callee: expect_str(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`new` expects callee string"))?,
                "callee",
            )?
            .to_string(),
        }),
        "tainted-arg" => {
            let arg_index = as_int(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`tainted-arg` expects argIndex int"))?,
            )? as usize;
            let mut class = None;
            let mut i = 2;
            while i < items.len() {
                let kw = expect_keyword(&items[i])?;
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| err_at(&items[i], "missing keyword value"))?;
                if kw == "class" {
                    let s = expect_sym_or_str(val)?;
                    class = Some(parse_vuln_class_str(&s).map_err(|m| err_at(val, m))?);
                } else {
                    return Err(err_at(
                        &items[i],
                        format!("unknown tainted-arg keyword :{kw}"),
                    ));
                }
                i += 2;
            }
            Ok(Predicate::TaintedArg { arg_index, class })
        }
        "arg-literal" => {
            let arg_index = as_int(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`arg-literal` expects argIndex int"))?,
            )? as usize;
            let equals = expect_str(
                items
                    .get(2)
                    .ok_or_else(|| err_at(node, "`arg-literal` expects literal string"))?,
                "equals",
            )?
            .to_string();
            Ok(Predicate::ArgLiteral { arg_index, equals })
        }
        "arg-regex" => {
            let arg_index = as_int(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`arg-regex` expects argIndex int"))?,
            )? as usize;
            let pattern = expect_str(
                items
                    .get(2)
                    .ok_or_else(|| err_at(node, "`arg-regex` expects regex string"))?,
                "pattern",
            )?
            .to_string();
            Ok(Predicate::ArgRegex { arg_index, pattern })
        }
        "arg-prop-bool" => {
            let arg_index = as_int(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`arg-prop-bool` expects argIndex"))?,
            )? as usize;
            let property = expect_str(
                items
                    .get(2)
                    .ok_or_else(|| err_at(node, "`arg-prop-bool` expects property"))?,
                "property",
            )?
            .to_string();
            let equals = as_bool(
                items
                    .get(3)
                    .ok_or_else(|| err_at(node, "`arg-prop-bool` expects true/false"))?,
            )?;
            Ok(Predicate::ArgPropBool {
                arg_index,
                property,
                equals,
            })
        }
        "assign-prop" => Ok(Predicate::AssignProp {
            property: expect_str(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`assign-prop` expects property string"))?,
                "property",
            )?
            .to_string(),
        }),
        "jsx-attr" => Ok(Predicate::JsxAttr {
            name: expect_str(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`jsx-attr` expects name string"))?,
                "name",
            )?
            .to_string(),
        }),
        "tainted-rhs" => {
            let mut class = None;
            let mut i = 1;
            while i < items.len() {
                let kw = expect_keyword(&items[i])?;
                let val = items
                    .get(i + 1)
                    .ok_or_else(|| err_at(&items[i], "missing keyword value"))?;
                if kw == "class" {
                    let s = expect_sym_or_str(val)?;
                    class = Some(parse_vuln_class_str(&s).map_err(|m| err_at(val, m))?);
                } else {
                    return Err(err_at(
                        &items[i],
                        format!("unknown tainted-rhs keyword :{kw}"),
                    ));
                }
                i += 2;
            }
            Ok(Predicate::TaintedRhs { class })
        }
        "source-regex" => Ok(Predicate::SourceRegex {
            pattern: expect_str(
                items
                    .get(1)
                    .ok_or_else(|| err_at(node, "`source-regex` expects regex string"))?,
                "pattern",
            )?
            .to_string(),
        }),
        other => Err(err_at(node, format!("unknown predicate `{other}`"))),
    }
}

fn decode_test(node: &SexpNode, items: &[SexpNode]) -> Result<PackTest, PackError> {
    let name = items
        .get(1)
        .and_then(as_str)
        .ok_or_else(|| err_at(node, "expected test name string"))?
        .to_string();
    let mut path = "pack-test.js".to_string();
    let mut code = None;
    let mut expect = Vec::new();
    let mut forbid = Vec::new();

    let mut i = 2;
    while i < items.len() {
        let kw = expect_keyword(&items[i])?;
        let val = items
            .get(i + 1)
            .ok_or_else(|| err_at(&items[i], format!("missing value for :{kw}")))?;
        match kw {
            "path" => path = expect_str(val, "path")?.to_string(),
            "code" => code = Some(expect_str(val, "code")?.to_string()),
            "expect" => {
                for item in as_list(val)? {
                    expect.push(expect_str(item, "expect rule id")?.to_string());
                }
            }
            "forbid" => {
                for item in as_list(val)? {
                    forbid.push(expect_str(item, "forbid rule id")?.to_string());
                }
            }
            other => return Err(err_at(&items[i], format!("unknown test keyword :{other}"))),
        }
        i += 2;
    }

    Ok(PackTest {
        name: name.clone(),
        path,
        code: code.ok_or_else(|| err_at(node, format!("test '{name}' missing :code")))?,
        expect,
        forbid,
    })
}

fn tokenize_and_parse(input: &str) -> Result<Vec<SexpNode>, PackError> {
    let mut parser = SexpParser {
        chars: input.char_indices().peekable(),
        src: input,
        line: 1,
        col: 1,
    };
    let mut forms = Vec::new();
    parser.skip_ws_and_comments();
    while parser.chars.peek().is_some() {
        forms.push(parser.parse_node()?);
        parser.skip_ws_and_comments();
    }
    Ok(forms)
}

struct SexpParser<'a> {
    chars: std::iter::Peekable<std::str::CharIndices<'a>>,
    src: &'a str,
    line: usize,
    col: usize,
}

impl SexpParser<'_> {
    fn bump(&mut self) -> Option<char> {
        let (_, ch) = self.chars.next()?;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn peek_char(&mut self) -> Option<char> {
        self.chars.peek().map(|&(_, c)| c)
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch.is_whitespace() {
                self.bump();
            } else if ch == ';' {
                while let Some(c) = self.bump() {
                    if c == '\n' {
                        break;
                    }
                }
            } else {
                break;
            }
        }
    }

    fn parse_node(&mut self) -> Result<SexpNode, PackError> {
        self.skip_ws_and_comments();
        let line = self.line;
        let col = self.col;
        let Some(ch) = self.peek_char() else {
            return Err(PackError::Sexp {
                line,
                col,
                message: "unexpected end of input".into(),
            });
        };

        if ch == '(' {
            self.bump();
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments();
                match self.peek_char() {
                    None => {
                        return Err(PackError::Sexp {
                            line,
                            col,
                            message: "unclosed `(`".into(),
                        });
                    }
                    Some(')') => {
                        self.bump();
                        break;
                    }
                    Some(_) => items.push(self.parse_node()?),
                }
            }
            return Ok(SexpNode {
                kind: SexpKind::List(items),
                line,
                col,
            });
        }

        if ch == ')' {
            return Err(PackError::Sexp {
                line,
                col,
                message: "unexpected `)`".into(),
            });
        }

        if ch == '"' {
            let s = self.parse_string(line, col)?;
            return Ok(SexpNode {
                kind: SexpKind::Str(s),
                line,
                col,
            });
        }

        let mut atom = String::new();
        while let Some(c) = self.peek_char() {
            if c.is_whitespace() || matches!(c, '(' | ')' | ';' | '"') {
                break;
            }
            atom.push(c);
            self.bump();
        }
        let kind = if let Some(kw) = atom.strip_prefix(':') {
            SexpKind::Keyword(kw.to_string())
        } else if atom == "true" {
            SexpKind::Bool(true)
        } else if atom == "false" {
            SexpKind::Bool(false)
        } else if let Ok(n) = atom.parse::<i64>() {
            SexpKind::Int(n)
        } else {
            SexpKind::Symbol(atom)
        };
        let _ = self.src;
        Ok(SexpNode { kind, line, col })
    }

    fn parse_string(&mut self, start_line: usize, start_col: usize) -> Result<String, PackError> {
        self.bump(); // opening "
        let mut out = String::new();
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.bump() else {
                        break;
                    };
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                c => out.push(c),
            }
        }
        Err(PackError::Sexp {
            line: start_line,
            col: start_col,
            message: "unterminated string literal".into(),
        })
    }
}

fn parse_confidence(raw: &str) -> Result<Confidence, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(Confidence::Low),
        "medium" | "med" => Ok(Confidence::Medium),
        "high" => Ok(Confidence::High),
        other => Err(format!(
            "unknown confidence '{other}' (expected low, medium, or high)"
        )),
    }
}

fn err_at(node: &SexpNode, msg: impl Into<String>) -> PackError {
    PackError::Sexp {
        line: node.line,
        col: node.col,
        message: msg.into(),
    }
}

fn as_list(node: &SexpNode) -> Result<&[SexpNode], PackError> {
    match &node.kind {
        SexpKind::List(items) => Ok(items),
        _ => Err(err_at(node, "expected S-expression list `(...)`")),
    }
}

fn as_sym(node: &SexpNode) -> Option<&str> {
    match &node.kind {
        SexpKind::Symbol(s) => Some(s.as_str()),
        _ => None,
    }
}

fn as_str(node: &SexpNode) -> Option<&str> {
    match &node.kind {
        SexpKind::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn expect_str<'a>(node: &'a SexpNode, ctx: &str) -> Result<&'a str, PackError> {
    as_str(node).ok_or_else(|| err_at(node, format!("expected string literal for {ctx}")))
}

fn expect_sym_or_str(node: &SexpNode) -> Result<String, PackError> {
    match &node.kind {
        SexpKind::Symbol(s) | SexpKind::Str(s) => Ok(s.clone()),
        _ => Err(err_at(node, "expected symbol or string")),
    }
}

fn expect_keyword(node: &SexpNode) -> Result<&str, PackError> {
    match &node.kind {
        SexpKind::Keyword(k) => Ok(k.as_str()),
        _ => Err(err_at(node, "expected `:keyword`")),
    }
}

fn as_int(node: &SexpNode) -> Result<i64, PackError> {
    match node.kind {
        SexpKind::Int(n) => Ok(n),
        _ => Err(err_at(node, "expected integer")),
    }
}

fn as_bool(node: &SexpNode) -> Result<bool, PackError> {
    match node.kind {
        SexpKind::Bool(b) => Ok(b),
        _ => Err(err_at(node, "expected boolean `true` or `false`")),
    }
}
