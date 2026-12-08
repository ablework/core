//! Obfuscator, minifier, and anti-analysis fingerprints.
//!
//! Owner: obfuscation signal workstream. Use stable ids: `obfuscator.*`,
//! `anti_analysis.*`, `minifier.*`. High-yield means the signal identifies a
//! specific tool or trick and points at concrete evidence.
//!
//! Text markers live in fixed arrays so the resulting evidence order is
//! deterministic. Structural markers (string-array declarations and debugger
//! traps) are read from the AST; each contributes exactly one signal whose
//! evidence points at the node that triggered it.

use oxc_ast::ast::{
    ArrayExpression, BinaryExpression, BindingIdentifier, DebuggerStatement, Expression,
    ForStatement, Statement, SwitchStatement, ThrowStatement, TryStatement, VariableDeclarator,
    WhileStatement,
};
use oxc_ast_visit::{Visit, walk};
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{BinaryOperator, UnaryOperator};

use crate::signal::{Collector, Confidence, Kind, Signal};

/// One group of text needles that share an id, confidence, and detail line.
struct TextRule {
    id: &'static str,
    kind: Kind,
    name: &'static str,
    confidence: Confidence,
    high_yield: bool,
    detail: &'static str,
    needles: &'static [&'static str],
}

/// Records every matching needle. Duplicate ids are merged by the collector,
/// which keeps the highest confidence and the union of evidence.
fn collect_text(collector: &mut Collector<'_, '_>, rules: &[TextRule]) {
    for rule in rules {
        for needle in rule.needles {
            collector.marker(
                Signal::new(
                    rule.id,
                    rule.kind,
                    rule.name,
                    rule.confidence,
                    rule.high_yield,
                    rule.detail,
                ),
                needle,
            );
        }
    }
}

/// Finds the first variable declarator initialized with an array of at least
/// five string literals: the shape of a string-array obfuscator table.
#[derive(Default)]
struct StringArrayVisitor {
    found: Option<Span>,
}

impl<'a> Visit<'a> for StringArrayVisitor {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if self.found.is_none()
            && let Some(Expression::ArrayExpression(array)) = &declarator.init
            && string_literal_count(array) >= 5
        {
            self.found = Some(declarator.span);
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

fn string_literal_count(array: &ArrayExpression<'_>) -> usize {
    array
        .elements
        .iter()
        .filter(|element| {
            matches!(
                element,
                oxc_ast::ast::ArrayExpressionElement::StringLiteral(_)
            )
        })
        .count()
}

/// Counts `debugger` statements and remembers the first one for evidence.
#[derive(Default)]
struct DebuggerVisitor {
    count: usize,
    first: Option<Span>,
}

impl<'a> Visit<'a> for DebuggerVisitor {
    fn visit_debugger_statement(&mut self, statement: &DebuggerStatement) {
        self.count += 1;
        if self.first.is_none() {
            self.first = Some(statement.span);
        }
    }
}

fn is_invisible_or_filler(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}'..='\u{200D}' | '\u{FEFF}' | '\u{3164}' | '\u{FFA0}' | '\u{115F}' | '\u{1160}'
    )
}

/// Detects invisible/zero-width Unicode identifiers and `\uXXXX`-escaped identifiers.
struct UnicodeIdentVisitor<'s> {
    source: &'s str,
    invisible: Option<Span>,
}

impl<'a> Visit<'a> for UnicodeIdentVisitor<'_> {
    fn visit_binding_identifier(&mut self, ident: &BindingIdentifier<'a>) {
        if self.invisible.is_none() {
            let raw = self
                .source
                .get(ident.span.start as usize..ident.span.end as usize)
                .unwrap_or("");
            if ident.name.as_str().chars().any(is_invisible_or_filler) || raw.contains("\\u") {
                self.invisible = Some(ident.span);
            }
        }
    }
}

/// Detects stateful control-flow flattening, exception-driven CFF, and bytecode VM dispatch loops.
#[derive(Default)]
struct StructuralObfVisitor {
    stateful_cff: Option<Span>,
    exception_cff: Option<Span>,
    bytecode_vm: Option<Span>,
    mba: Option<Span>,
}

impl StructuralObfVisitor {
    fn inspect_loop_body(&mut self, loop_span: Span, body: &Statement<'_>) {
        let mut scan = LoopBodyScan::default();
        scan.visit_statement(body);
        if self.bytecode_vm.is_none()
            && let Some(span) = scan.vm_switch
        {
            self.bytecode_vm = Some(span);
        }
        if self.exception_cff.is_none() && scan.has_try_catch && scan.throw_count >= 2 {
            self.exception_cff = Some(loop_span);
        }
        if self.stateful_cff.is_none()
            && let Some(span) = scan.stateful_switch
        {
            self.stateful_cff = Some(span);
        }
    }
}

#[derive(Default)]
struct LoopBodyScan {
    vm_switch: Option<Span>,
    stateful_switch: Option<Span>,
    has_try_catch: bool,
    throw_count: usize,
}

impl<'a> Visit<'a> for LoopBodyScan {
    fn visit_function(
        &mut self,
        _func: &oxc_ast::ast::Function<'a>,
        _flags: oxc_syntax::scope::ScopeFlags,
    ) {
        // Do not descend into nested functions.
    }

    fn visit_arrow_function_expression(
        &mut self,
        _arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
    ) {
    }

    fn visit_try_statement(&mut self, stmt: &TryStatement<'a>) {
        if stmt.handler.is_some() {
            self.has_try_catch = true;
        }
        walk::walk_try_statement(self, stmt);
    }

    fn visit_throw_statement(&mut self, stmt: &ThrowStatement<'a>) {
        self.throw_count += 1;
        walk::walk_throw_statement(self, stmt);
    }

    fn visit_switch_statement(&mut self, stmt: &SwitchStatement<'a>) {
        if self.vm_switch.is_none()
            && stmt.cases.len() >= 8
            && matches!(stmt.discriminant, Expression::ComputedMemberExpression(_))
        {
            self.vm_switch = Some(stmt.span);
        }
        if self.stateful_switch.is_none()
            && stmt.cases.len() >= 3
            && let Expression::Identifier(disc) = &stmt.discriminant
        {
            let name = disc.name.as_str();
            let mut reassigned_cases = 0usize;
            for case in &stmt.cases {
                let mut finder = AssignFinder { name, found: false };
                for s in &case.consequent {
                    finder.visit_statement(s);
                }
                if finder.found {
                    reassigned_cases += 1;
                }
            }
            if reassigned_cases >= 2 {
                self.stateful_switch = Some(stmt.span);
            }
        }
        walk::walk_switch_statement(self, stmt);
    }
}

struct AssignFinder<'a> {
    name: &'a str,
    found: bool,
}

impl<'a> Visit<'a> for AssignFinder<'_> {
    fn visit_assignment_expression(&mut self, expr: &oxc_ast::ast::AssignmentExpression<'a>) {
        if let oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(id) = &expr.left
            && id.name.as_str() == self.name
        {
            self.found = true;
        }
        walk::walk_assignment_expression(self, expr);
    }
}

#[derive(Default)]
struct MbaMetrics {
    bitwise: usize,
    arith: usize,
    total: usize,
}

impl<'a> Visit<'a> for MbaMetrics {
    fn visit_binary_expression(&mut self, expr: &BinaryExpression<'a>) {
        self.total += 1;
        match expr.operator {
            BinaryOperator::BitwiseAnd | BinaryOperator::BitwiseOR | BinaryOperator::BitwiseXOR => {
                self.bitwise += 1
            }
            BinaryOperator::Addition
            | BinaryOperator::Subtraction
            | BinaryOperator::Multiplication => self.arith += 1,
            _ => {}
        }
        walk::walk_binary_expression(self, expr);
    }

    fn visit_unary_expression(&mut self, expr: &oxc_ast::ast::UnaryExpression<'a>) {
        if expr.operator == UnaryOperator::BitwiseNot {
            self.bitwise += 1;
            self.total += 1;
        }
        walk::walk_unary_expression(self, expr);
    }
}

impl<'a> Visit<'a> for StructuralObfVisitor {
    fn visit_while_statement(&mut self, stmt: &WhileStatement<'a>) {
        self.inspect_loop_body(stmt.span, &stmt.body);
        walk::walk_while_statement(self, stmt);
    }

    fn visit_for_statement(&mut self, stmt: &ForStatement<'a>) {
        self.inspect_loop_body(stmt.span, &stmt.body);
        walk::walk_for_statement(self, stmt);
    }

    fn visit_binary_expression(&mut self, expr: &BinaryExpression<'a>) {
        if self.mba.is_none() {
            let mut m = MbaMetrics::default();
            m.visit_binary_expression(expr);
            if m.bitwise >= 2 && m.arith >= 1 && m.total >= 4 {
                self.mba = Some(expr.span());
                return;
            }
        }
        walk::walk_binary_expression(self, expr);
    }
}

/// Registers obfuscation and anti-analysis signals.
pub fn collect(collector: &mut Collector<'_, '_>) {
    let rules: &[TextRule] = &[
        // Obfuscators.
        TextRule {
            id: "obfuscator.javascript_obfuscator",
            kind: Kind::Obfuscator,
            name: "javascript-obfuscator",
            confidence: Confidence::High,
            high_yield: true,
            detail: "javascript-obfuscator identifier style",
            needles: &["_0x"],
        },
        TextRule {
            id: "obfuscator.rotation",
            kind: Kind::Obfuscator,
            name: "string array rotation",
            confidence: Confidence::High,
            high_yield: true,
            detail: "rotating string-array decoder",
            needles: &["while (!![])"],
        },
        TextRule {
            id: "obfuscator.rotation",
            kind: Kind::Obfuscator,
            name: "string array rotation",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "rotating string-array decoder",
            needles: &[".push(", ".shift("],
        },
        TextRule {
            id: "obfuscator.control_flow_flattening",
            kind: Kind::Obfuscator,
            name: "control flow flattening",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "switch dispatcher / order array",
            needles: &["split(\"|\")", "split('|')", "while (!![])"],
        },
        TextRule {
            id: "obfuscator.base64_decoder",
            kind: Kind::Obfuscator,
            name: "base64 decoder",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "base64 or char-code string decoder",
            needles: &["atob(", "String.fromCharCode"],
        },
        TextRule {
            id: "obfuscator.json_encoding",
            kind: Kind::Obfuscator,
            name: "JSON encoding",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "JSON.parse/stringify string decoder",
            needles: &["JSON.parse(", "JSON.stringify("],
        },
        TextRule {
            id: "obfuscator.regexp_constructor",
            kind: Kind::Obfuscator,
            name: "RegExp constructor",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "RegExp built from decoded strings",
            needles: &["new RegExp(", "RegExp("],
        },
        TextRule {
            id: "obfuscator.string_reverse",
            kind: Kind::Obfuscator,
            name: "reversed string",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "split/reverse/join string reconstruction",
            needles: &[
                "split(\"\").reverse().join(\"\")",
                "split('').reverse().join('')",
            ],
        },
        TextRule {
            id: "obfuscator.packer_dean_edwards",
            kind: Kind::Obfuscator,
            name: "Dean Edwards P.A.C.K.E.R.",
            confidence: Confidence::High,
            high_yield: true,
            detail: "base-N dictionary eval packer",
            needles: &["eval(function(p,a,c,k,e,"],
        },
        TextRule {
            id: "obfuscator.jjencode",
            kind: Kind::Obfuscator,
            name: "JJEncode",
            confidence: Confidence::High,
            high_yield: true,
            detail: "punctuation-only JJEncode payload",
            needles: &["$=~[];"],
        },
        TextRule {
            id: "obfuscator.aaencode",
            kind: Kind::Obfuscator,
            name: "AAEncode",
            confidence: Confidence::High,
            high_yield: true,
            detail: "kaomoji/emoticon AAEncode payload",
            needles: &["ﾟωﾟﾉ="],
        },
        TextRule {
            id: "obfuscator.embedded_wasm",
            kind: Kind::Obfuscator,
            name: "embedded WebAssembly",
            confidence: Confidence::High,
            high_yield: true,
            detail: "inline Base64 WebAssembly binary payload",
            needles: &["AGFzbQE"],
        },
        TextRule {
            id: "obfuscator.data_uri_script",
            kind: Kind::Obfuscator,
            name: "data URI JavaScript payload",
            confidence: Confidence::High,
            high_yield: true,
            detail: "inline data:text/javascript payload smuggling",
            needles: &["data:text/javascript", "data:application/javascript"],
        },
        TextRule {
            id: "anti_analysis.proxy_trap",
            kind: Kind::AntiAnalysis,
            name: "Proxy metaprogramming trap",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "Proxy object intercepting property or call semantics",
            needles: &["new Proxy("],
        },
        TextRule {
            id: "anti_analysis.self_defending",
            kind: Kind::AntiAnalysis,
            name: "self-defending check",
            confidence: Confidence::High,
            high_yield: true,
            detail: "catastrophic regex Function.toString formatting trap",
            needles: &["(((.+)+)+)+$"],
        },
        // Anti-analysis tricks.
        TextRule {
            id: "anti_analysis.dynamic_code",
            kind: Kind::AntiAnalysis,
            name: "dynamic code",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "dynamic code evaluation marker",
            needles: &["eval(", "new Function(", "Function("],
        },
        TextRule {
            id: "anti_analysis.devtools_detection",
            kind: Kind::AntiAnalysis,
            name: "devtools detection",
            confidence: Confidence::Medium,
            high_yield: true,
            detail: "developer tools size-delta fingerprint check",
            needles: &["outerWidth - innerWidth", "outerHeight - innerHeight"],
        },
        TextRule {
            id: "anti_analysis.devtools_detection",
            kind: Kind::AntiAnalysis,
            name: "devtools detection",
            confidence: Confidence::Medium,
            high_yield: false,
            detail: "developer tools fingerprint check",
            needles: &["devtools"],
        },
        TextRule {
            id: "anti_analysis.sandbox_detection",
            kind: Kind::AntiAnalysis,
            name: "sandbox detection",
            confidence: Confidence::High,
            high_yield: true,
            detail: "automation/sandbox fingerprint check",
            needles: &[
                "navigator.webdriver",
                "HeadlessChrome",
                "puppeteer",
                "playwright",
            ],
        },
        // Minifiers.
        TextRule {
            id: "minifier.terser",
            kind: Kind::Minification,
            name: "terser",
            confidence: Confidence::Low,
            high_yield: false,
            detail: "terser banner or tool marker",
            needles: &["/*!", "terser"],
        },
    ];

    collect_text(collector, rules);

    let mut strings = StringArrayVisitor::default();
    strings.visit_program(collector.program);
    if let Some(span) = strings.found {
        let mut signal = Signal::new(
            "obfuscator.string_array",
            Kind::Obfuscator,
            "string array",
            Confidence::Medium,
            true,
            "string-array obfuscation table",
        );
        signal.evidence.push(
            collector.sparse_evidence(span, "array declaration with five or more string literals"),
        );
        collector.push(signal);
    }

    let mut debuggers = DebuggerVisitor::default();
    debuggers.visit_program(collector.program);
    if let Some(span) = debuggers.first {
        let confidence = if debuggers.count >= 2 {
            Confidence::High
        } else {
            Confidence::Medium
        };
        let mut signal = Signal::new(
            "anti_analysis.debugger_trap",
            Kind::AntiAnalysis,
            "debugger trap",
            confidence,
            true,
            format!(
                "{} debugger statement(s) used as an anti-analysis trap",
                debuggers.count
            ),
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "first debugger statement"));
        collector.push(signal);
    }

    // JSFuck character-set ratio detector.
    let mut non_ws = 0usize;
    let mut jsfuck_chars = 0usize;
    for b in collector.source.bytes() {
        if !b.is_ascii_whitespace() {
            non_ws += 1;
            if matches!(b, b'[' | b']' | b'(' | b')' | b'!' | b'+') {
                jsfuck_chars += 1;
            }
        }
    }
    if non_ws >= 100 && jsfuck_chars * 10 >= non_ws * 9 {
        let mut signal = Signal::new(
            "obfuscator.jsfuck",
            Kind::Obfuscator,
            "JSFuck",
            Confidence::High,
            true,
            "esoteric 6-character JSFuck encoding",
        );
        let end = u32::try_from(collector.source.len().min(64)).unwrap_or(0);
        signal
            .evidence
            .push(collector.sparse_evidence(Span::new(0, end), "JSFuck symbol-only source"));
        collector.push(signal);
    }

    let mut unicode_idents = UnicodeIdentVisitor {
        source: collector.source,
        invisible: None,
    };
    unicode_idents.visit_program(collector.program);
    if let Some(span) = unicode_idents.invisible {
        let mut signal = Signal::new(
            "obfuscator.invisible_unicode",
            Kind::Obfuscator,
            "invisible or escaped Unicode identifier",
            Confidence::High,
            true,
            "zero-width/filler or \\u-escaped identifier obfuscation",
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "obfuscated Unicode identifier"));
        collector.push(signal);
    }

    let mut structural = StructuralObfVisitor::default();
    structural.visit_program(collector.program);
    if let Some(span) = structural.stateful_cff {
        let mut signal = Signal::new(
            "obfuscator.stateful_cff",
            Kind::Obfuscator,
            "stateful control flow flattening",
            Confidence::High,
            true,
            "state-machine switch-in-loop dispatcher",
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "stateful switch dispatcher"));
        collector.push(signal);
    }
    if let Some(span) = structural.exception_cff {
        let mut signal = Signal::new(
            "obfuscator.exception_cff",
            Kind::Obfuscator,
            "exception-driven control flow flattening",
            Confidence::High,
            true,
            "try/catch/throw dispatcher loop",
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "exception-driven dispatcher loop"));
        collector.push(signal);
    }
    if let Some(span) = structural.mba {
        let mut signal = Signal::new(
            "obfuscator.mba_expressions",
            Kind::Obfuscator,
            "mixed boolean-arithmetic",
            Confidence::Medium,
            true,
            "dense bitwise + arithmetic MBA expression",
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "MBA expression"));
        collector.push(signal);
    }
    if let Some(span) = structural.bytecode_vm {
        let mut signal = Signal::new(
            "obfuscator.bytecode_vm",
            Kind::Obfuscator,
            "bytecode virtual machine",
            Confidence::High,
            true,
            "indexed fetch-decode-execute VM switch loop",
        );
        signal
            .evidence
            .push(collector.sparse_evidence(span, "VM dispatch switch"));
        collector.push(signal);
    }

    // Trojan Source Unicode BiDi control character detector.
    if let Some((byte_idx, ch)) = collector
        .source
        .char_indices()
        .find(|&(_, ch)| matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        let mut signal = Signal::new(
            "anti_analysis.trojan_source_bidi",
            Kind::AntiAnalysis,
            "Trojan Source BiDi override",
            Confidence::High,
            true,
            "Unicode bidirectional control character concealing source layout",
        );
        let start = u32::try_from(byte_idx).unwrap_or(0);
        let end = u32::try_from(byte_idx + ch.len_utf8()).unwrap_or(start);
        signal
            .evidence
            .push(collector.sparse_evidence(Span::new(start, end), "BiDi control character"));
        collector.push(signal);
    }
}

#[cfg(test)]
mod tests {
    use crate::signal::Signal;
    use crate::signal::{Confidence, Kind, Report};
    use std::path::Path;

    fn signal<'a>(report: &'a Report, id: &str) -> &'a Signal {
        report
            .signals
            .iter()
            .find(|signal| signal.id == id)
            .unwrap_or_else(|| panic!("missing signal {id}"))
    }

    fn assert_evidence_in_bounds(report: &Report, source: &str) {
        for signal in &report.signals {
            for evidence in &signal.evidence {
                assert!(
                    evidence.start <= evidence.end,
                    "{} has reversed evidence span",
                    signal.id
                );
                assert!(
                    evidence.end as usize <= source.len(),
                    "{} evidence exceeds source",
                    signal.id
                );
            }
        }
    }

    #[test]
    fn javascript_obfuscator_identifier_is_high_yield() {
        let source = "var _0x4f2a = function () { return 'value'; };";
        let report = Report::run(Path::new("x.js"), source);
        let found = signal(&report, "obfuscator.javascript_obfuscator");
        assert_eq!(found.kind, Kind::Obfuscator);
        assert_eq!(found.confidence, Confidence::High);
        assert!(found.high_yield);
        assert_eq!(found.evidence.len(), 1);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn string_array_declaration_has_one_evidence_span() {
        let source = "var table = ['alpha', 'beta', 'gamma', 'delta', 'epsilon', 'zeta'];";
        let report = Report::run(Path::new("x.js"), source);
        let found = signal(&report, "obfuscator.string_array");
        assert_eq!(found.kind, Kind::Obfuscator);
        assert_eq!(found.confidence, Confidence::Medium);
        assert!(found.high_yield);
        assert_eq!(found.evidence.len(), 1);
        assert!(found.evidence[0].start < found.evidence[0].end);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn rotation_loop_is_high_yield() {
        let source = "while (!![]) { items.push(items.shift()); }";
        let report = Report::run(Path::new("x.js"), source);
        let found = signal(&report, "obfuscator.rotation");
        assert_eq!(found.kind, Kind::Obfuscator);
        assert_eq!(found.confidence, Confidence::High);
        assert!(found.high_yield);
        assert_evidence_in_bounds(&report, source);
    }

    #[test]
    fn debugger_traps_scale_with_statement_count() {
        let two_source = "debugger;\ndebugger;\n";
        let two = Report::run(Path::new("x.js"), two_source);
        let trap = signal(&two, "anti_analysis.debugger_trap");
        assert_eq!(trap.kind, Kind::AntiAnalysis);
        assert_eq!(trap.confidence, Confidence::High);
        assert!(trap.high_yield);
        assert_eq!(trap.evidence.len(), 1);
        assert_evidence_in_bounds(&two, two_source);

        let one_source = "function check() { debugger; }\ncheck();\n";
        let one = Report::run(Path::new("x.js"), one_source);
        let trap = signal(&one, "anti_analysis.debugger_trap");
        assert_eq!(trap.confidence, Confidence::Medium);
        assert!(trap.high_yield);
        assert_eq!(trap.evidence.len(), 1);
        assert_evidence_in_bounds(&one, one_source);
    }

    #[test]
    fn plain_source_has_no_high_yield_signals() {
        let source = "const answer = 40 + 2;\nfunction add(a, b) { return a + b; }\nconsole.log(add(answer, 1));\n";
        let report = Report::run(Path::new("x.js"), source);
        assert!(
            report.signals.iter().all(|signal| !signal.high_yield),
            "plain source produced high-yield signals: {report:?}"
        );
        assert_evidence_in_bounds(&report, source);
    }
}
