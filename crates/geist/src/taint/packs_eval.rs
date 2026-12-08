//! Hot-loaded `.geist`/`.json` `RulePack` predicate evaluation and finding emission.

use oxc_ast::ast::*;
use oxc_span::Span;
use prism::ast_util::{object_property, string_value};

use crate::env::RuntimeEnv;
use crate::pack::{PackRule, Predicate, compile_bounded_regex, matches_pattern};
use crate::taxonomy::TriageTaxonomy;

use super::{CustomVulnerability, TaintAnalyzer, TaintState, TraceStep, TraceStepKind};

pub(super) enum CustomSite<'b, 'ast> {
    Call {
        callee: &'b str,
        args: &'b [Argument<'ast>],
        span: Span,
    },
    New {
        callee: &'b str,
        args: &'b [Argument<'ast>],
        span: Span,
    },
    Assign {
        prop: &'b str,
        rhs: &'b Expression<'ast>,
        span: Span,
    },
    Jsx {
        attr: &'b str,
        rhs: &'b Expression<'ast>,
        span: Span,
    },
}

impl CustomSite<'_, '_> {
    fn span(&self) -> Span {
        match *self {
            Self::Call { span, .. }
            | Self::New { span, .. }
            | Self::Assign { span, .. }
            | Self::Jsx { span, .. } => span,
        }
    }
}

impl<'a, 'ast> TaintAnalyzer<'a, 'ast> {
    pub(super) fn check_custom_source_regex_rules(&mut self) {
        if self.packs.is_empty() {
            return;
        }
        let mut to_emit = Vec::new();
        for pack in &self.packs.packs {
            if let Some(req_rt) = pack.runtime
                && self.detected_env.primary != RuntimeEnv::Unknown
                && !self.detected_env.active.contains(&req_rt)
                && self.detected_env.primary != req_rt
            {
                continue;
            }
            for rule in &pack.rules {
                if let Predicate::SourceRegex { pattern } = &rule.when
                    && let Ok(re) = compile_bounded_regex(pattern)
                    && let Some(m) = re.find(self.unit.source)
                {
                    let span = Span::new(m.start() as u32, m.end() as u32);
                    to_emit.push((pack.runtime, rule.clone(), span));
                }
            }
        }
        for (pack_rt, rule, span) in to_emit {
            self.emit_custom_rule(pack_rt, &rule, span, None);
        }
    }

    pub(super) fn eval_custom_rules_at(&mut self, site: &CustomSite<'_, 'ast>) {
        if self.packs.is_empty() {
            return;
        }
        let mut matches = Vec::new();
        for pack in &self.packs.packs {
            if let Some(req_rt) = pack.runtime
                && self.detected_env.primary != RuntimeEnv::Unknown
                && !self.detected_env.active.contains(&req_rt)
                && self.detected_env.primary != req_rt
            {
                continue;
            }
            for rule in &pack.rules {
                if matches!(rule.when, Predicate::SourceRegex { .. }) {
                    continue;
                }
                let (matched, taint_opt) = self.eval_pack_predicate(&rule.when, site);
                if matched {
                    matches.push((pack.runtime, rule.clone(), site.span(), taint_opt));
                }
            }
        }
        for (pack_rt, rule, span, taint_opt) in matches {
            self.emit_custom_rule(pack_rt, &rule, span, taint_opt.as_ref());
        }
    }

    fn eval_pack_predicate(
        &self,
        pred: &Predicate,
        site: &CustomSite<'_, 'ast>,
    ) -> (bool, Option<TaintState>) {
        match pred {
            Predicate::And { clauses } => {
                let mut best_taint = None;
                for c in clauses {
                    let (ok, t) = self.eval_pack_predicate(c, site);
                    if !ok {
                        return (false, None);
                    }
                    if best_taint.is_none() {
                        best_taint = t;
                    }
                }
                (true, best_taint)
            }
            Predicate::Or { clauses } => {
                for c in clauses {
                    let (ok, t) = self.eval_pack_predicate(c, site);
                    if ok {
                        return (true, t);
                    }
                }
                (false, None)
            }
            Predicate::Not { clause } => {
                let (ok, _) = self.eval_pack_predicate(clause, site);
                (!ok, None)
            }
            Predicate::Call { callee } => match site {
                CustomSite::Call { callee: actual, .. } => (matches_pattern(callee, actual), None),
                _ => (false, None),
            },
            Predicate::New { callee } => match site {
                CustomSite::New { callee: actual, .. } => (matches_pattern(callee, actual), None),
                _ => (false, None),
            },
            Predicate::TaintedArg { arg_index, class } => match site {
                CustomSite::Call { args, .. } | CustomSite::New { args, .. } => {
                    let Some(expr) = args.get(*arg_index).and_then(Argument::as_expression) else {
                        return (false, None);
                    };
                    let Some(taint) = self.eval_expr_taint(expr) else {
                        return (false, None);
                    };
                    if let Some(cls) = class
                        && taint.sanitized.contains(cls)
                    {
                        return (false, None);
                    }
                    (true, Some(taint))
                }
                _ => (false, None),
            },
            Predicate::ArgLiteral { arg_index, equals } => match site {
                CustomSite::Call { args, .. } | CustomSite::New { args, .. } => {
                    let ok = args
                        .get(*arg_index)
                        .and_then(Argument::as_expression)
                        .and_then(string_value)
                        .is_some_and(|s| s == *equals);
                    (ok, None)
                }
                _ => (false, None),
            },
            Predicate::ArgRegex { arg_index, pattern } => match site {
                CustomSite::Call { args, .. } | CustomSite::New { args, .. } => {
                    let ok = args
                        .get(*arg_index)
                        .and_then(Argument::as_expression)
                        .and_then(string_value)
                        .and_then(|s| {
                            compile_bounded_regex(pattern)
                                .ok()
                                .map(|re| re.is_match(&s))
                        })
                        .unwrap_or(false);
                    (ok, None)
                }
                _ => (false, None),
            },
            Predicate::ArgPropBool {
                arg_index,
                property,
                equals,
            } => match site {
                CustomSite::Call { args, .. } | CustomSite::New { args, .. } => {
                    let ok = args
                        .get(*arg_index)
                        .and_then(Argument::as_expression)
                        .and_then(|e| match e {
                            Expression::ObjectExpression(obj) => object_property(obj, property),
                            _ => None,
                        })
                        .is_some_and(|val| matches!(val, Expression::BooleanLiteral(b) if b.value == *equals));
                    (ok, None)
                }
                _ => (false, None),
            },
            Predicate::AssignProp { property } => match site {
                CustomSite::Assign { prop, .. } => (matches_pattern(property, prop), None),
                _ => (false, None),
            },
            Predicate::JsxAttr { name } => match site {
                CustomSite::Jsx { attr, .. } => (*attr == name.as_str(), None),
                _ => (false, None),
            },
            Predicate::TaintedRhs { class } => match site {
                CustomSite::Assign { rhs, .. } | CustomSite::Jsx { rhs, .. } => {
                    let Some(taint) = self.eval_expr_taint(rhs) else {
                        return (false, None);
                    };
                    if let Some(cls) = class
                        && taint.sanitized.contains(cls)
                    {
                        return (false, None);
                    }
                    (true, Some(taint))
                }
                _ => (false, None),
            },
            Predicate::SourceRegex { pattern } => {
                let ok = compile_bounded_regex(pattern)
                    .ok()
                    .is_some_and(|re| re.is_match(self.unit.source));
                (ok, None)
            }
        }
    }

    fn emit_custom_rule(
        &mut self,
        pack_rt: Option<RuntimeEnv>,
        rule: &PackRule,
        span: Span,
        source_taint: Option<&TaintState>,
    ) {
        let loc = self.location_of(span);
        if !self.custom_seen.insert((rule.id.clone(), loc.start.line)) {
            return;
        }
        let sink_snippet = self.snippet_of(span);
        let mut trace = Vec::new();
        if let Some(state) = source_taint {
            for step in &state.steps {
                if trace.len() < 4 {
                    trace.push(step.clone());
                }
            }
        }
        trace.push(TraceStep {
            kind: TraceStepKind::Sink,
            label: rule.message.clone(),
            snippet: sink_snippet.clone(),
            location: loc,
        });

        let base_tax = rule
            .class
            .map(TriageTaxonomy::for_class)
            .unwrap_or_else(|| TriageTaxonomy::from_rule_id(&rule.id));
        let taxonomy = TriageTaxonomy {
            cwe_id: rule.cwe.clone(),
            cwe_name: rule.cwe_name.clone().unwrap_or(base_tax.cwe_name),
            bugcrowd_vrt: rule.bugcrowd_vrt.clone().unwrap_or(base_tax.bugcrowd_vrt),
            hackerone_weakness: rule
                .hackerone_weakness
                .clone()
                .unwrap_or(base_tax.hackerone_weakness),
            impact: rule.impact.clone().unwrap_or(base_tax.impact),
            remediation: rule.remediation.clone().unwrap_or(base_tax.remediation),
        };

        let env = pack_rt.unwrap_or_else(|| self.infer_sink_env(RuntimeEnv::Unknown));
        let title = rule
            .title
            .clone()
            .or_else(|| rule.class.map(|c| c.title().to_string()))
            .unwrap_or_else(|| rule.id.clone());

        self.custom_findings.push(CustomVulnerability {
            rule_id: rule.id.clone(),
            title,
            env,
            severity: rule.severity,
            confidence: rule.confidence,
            message: rule.message.clone(),
            location: loc,
            snippet: sink_snippet,
            taxonomy,
            trace,
        });
    }
}
