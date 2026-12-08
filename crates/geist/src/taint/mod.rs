//! Intra-file lexical (`SymbolId`) taint, security-guard bypass, Electron/SSR,
//! and cross-boundary summary analyzer built on `crates/syntax`.

mod expr;
mod guards;
mod packs_eval;
mod sinks;
mod summary;
mod walk;

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::IdentifierReference;
use oxc_semantic::SymbolId;
use oxc_span::Span;
use prism::SyntaxUnit;
use prism::bindings::ModuleBindings;
use schema::finding::{Confidence, Location, Severity, TextSpan};
use serde::{Deserialize, Serialize};

use crate::env::{EnvDetection, RuntimeEnv};
use crate::model::VulnClass;
use crate::pack::RulePackSet;
use crate::taxonomy::TriageTaxonomy;

use self::guards::{ExtractedGuard, GuardKind};
use self::summary::{
    collect_relative_imports, collect_top_level_mutable_syms, extract_exported_param_sinks,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TraceStepKind {
    Source,
    Propagate,
    Sink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceStep {
    pub kind: TraceStepKind,
    pub label: String,
    pub snippet: String,
    pub location: Location,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawVulnerability {
    pub class: VulnClass,
    pub env: RuntimeEnv,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: String,
    pub location: Location,
    pub snippet: String,
    pub trace: Vec<TraceStep>,
}

/// Custom vulnerability finding matched by a hot-loaded `RulePack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomVulnerability {
    pub rule_id: String,
    pub title: String,
    pub env: RuntimeEnv,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: String,
    pub location: Location,
    pub snippet: String,
    pub taxonomy: TriageTaxonomy,
    pub trace: Vec<TraceStep>,
}

/// Summary of an exported function parameter reaching an internal sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedParamSink {
    pub fn_name: String,
    pub param_idx: usize,
    pub class: VulnClass,
    pub env: RuntimeEnv,
    pub message: String,
    pub location: Location,
    pub snippet: String,
}

/// Tainted arguments forwarded into a relative-imported helper function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSinkCall {
    pub module_specifier: String,
    pub imported_name: String,
    pub tainted_args: Vec<(usize, ImportedTaintArg)>,
    pub location: Location,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedTaintArg {
    pub label: String,
    pub steps: Vec<TraceStep>,
    pub sanitized: Vec<VulnClass>,
}

/// Cross-file and cross-world metadata extracted alongside intra-file findings.
#[derive(Debug, Clone, Default)]
pub struct FileFlowSummary {
    pub exported_sinks: Vec<ExportedParamSink>,
    pub imported_calls: Vec<ImportedSinkCall>,
    pub relays_untrusted_to_extension_bus: bool,
    pub bg_priv_sinks_from_message: Vec<(Location, String, String)>,
}

#[derive(Debug, Clone)]
pub(super) struct TaintState {
    pub(super) label: String,
    pub(super) steps: Vec<TraceStep>,
    pub(super) sanitized: HashSet<VulnClass>,
    pub(super) dynamic_sql_expr: bool,
    pub(super) cspt_path_expr: bool,
    pub(super) from_webext_sender: Option<SymbolId>,
    pub(super) sensitive_hint: bool,
    pub(super) clobber_source: bool,
}

impl TaintState {
    pub(super) fn from_source(
        label: impl Into<String>,
        snippet: String,
        location: Location,
    ) -> Self {
        let lbl = label.into();
        Self {
            label: lbl.clone(),
            steps: vec![TraceStep {
                kind: TraceStepKind::Source,
                label: lbl,
                snippet,
                location,
            }],
            sanitized: HashSet::new(),
            dynamic_sql_expr: false,
            cspt_path_expr: false,
            from_webext_sender: None,
            sensitive_hint: false,
            clobber_source: false,
        }
    }
}

/// Analyzes one parsed JavaScript/TypeScript `SyntaxUnit` for tainted dataflows,
/// guard bypasses, Electron/SSR flaws, and cross-file summaries.
#[must_use]
pub fn analyze_unit(
    unit: &SyntaxUnit<'_, '_>,
    detected_env: &EnvDetection,
) -> Vec<RawVulnerability> {
    analyze_unit_with_summary(unit, detected_env).0
}

/// Same as [`analyze_unit`], also returning cross-file & extension relay summaries.
#[must_use]
pub fn analyze_unit_with_summary(
    unit: &SyntaxUnit<'_, '_>,
    detected_env: &EnvDetection,
) -> (Vec<RawVulnerability>, FileFlowSummary) {
    let empty_packs = RulePackSet::default();
    let (raw, _custom, summary) = analyze_unit_with_packs(unit, detected_env, &empty_packs);
    (raw, summary)
}

/// Full intra-file + custom `RulePackSet` + summary analysis entry point.
#[must_use]
pub fn analyze_unit_with_packs(
    unit: &SyntaxUnit<'_, '_>,
    detected_env: &EnvDetection,
    packs: &RulePackSet,
) -> (
    Vec<RawVulnerability>,
    Vec<CustomVulnerability>,
    FileFlowSummary,
) {
    let bindings = ModuleBindings::collect(unit.program);
    let top_level_mutable_syms = collect_top_level_mutable_syms(&unit.program.body);
    let relative_imports = collect_relative_imports(&unit.program.body);

    let mut analyzer = TaintAnalyzer::new(
        unit,
        bindings,
        detected_env,
        packs,
        top_level_mutable_syms,
        relative_imports,
    );
    analyzer.check_custom_source_regex_rules();
    analyzer.visit_statements(&unit.program.body);

    let mut summary = FileFlowSummary {
        exported_sinks: Vec::new(),
        imported_calls: std::mem::take(&mut analyzer.imported_calls),
        relays_untrusted_to_extension_bus: analyzer.relays_untrusted_to_extension_bus,
        bg_priv_sinks_from_message: std::mem::take(&mut analyzer.bg_priv_sinks_from_message),
    };
    let findings = std::mem::take(&mut analyzer.findings);
    let custom_findings = std::mem::take(&mut analyzer.custom_findings);

    summary.exported_sinks =
        extract_exported_param_sinks(unit, detected_env, &analyzer.bindings, packs);
    (findings, custom_findings, summary)
}

pub(super) struct TaintAnalyzer<'a, 'ast> {
    pub(super) unit: &'a SyntaxUnit<'a, 'ast>,
    pub(super) bindings: ModuleBindings,
    pub(super) detected_env: &'a EnvDetection,
    pub(super) packs: &'a RulePackSet,
    pub(super) top_level_mutable_syms: HashSet<SymbolId>,
    pub(super) relative_imports: HashMap<SymbolId, (String, String)>,
    pub(super) sym_taint: HashMap<SymbolId, TaintState>,
    pub(super) param_syms: HashSet<SymbolId>,
    pub(super) dom_exec_element_syms: HashSet<SymbolId>,
    pub(super) path_guarded_syms: HashSet<SymbolId>,
    pub(super) missing_slash_path_syms: HashSet<SymbolId>,
    pub(super) origin_guarded_syms: HashSet<SymbolId>,
    pub(super) redirect_strict_guarded_syms: HashSet<SymbolId>,
    pub(super) redirect_slash_only_syms: HashSet<SymbolId>,
    pub(super) clobber_guarded_depth: usize,
    pub(super) electron_url_guarded_depth: usize,
    pub(super) proto_guarded_depth: usize,
    pub(super) in_handler_depth: usize,
    pub(super) in_webext_msg_handler_depth: usize,
    pub(super) capture_bg_priv_sinks: bool,
    pub(super) findings: Vec<RawVulnerability>,
    pub(super) custom_findings: Vec<CustomVulnerability>,
    pub(super) seen: HashSet<(&'static str, u32)>,
    pub(super) custom_seen: HashSet<(String, u32)>,
    pub(super) imported_calls: Vec<ImportedSinkCall>,
    pub(super) relays_untrusted_to_extension_bus: bool,
    pub(super) bg_priv_sinks_from_message: Vec<(Location, String, String)>,
}

impl<'a, 'ast> TaintAnalyzer<'a, 'ast> {
    pub(super) fn new(
        unit: &'a SyntaxUnit<'a, 'ast>,
        bindings: ModuleBindings,
        detected_env: &'a EnvDetection,
        packs: &'a RulePackSet,
        top_level_mutable_syms: HashSet<SymbolId>,
        relative_imports: HashMap<SymbolId, (String, String)>,
    ) -> Self {
        Self {
            unit,
            bindings,
            detected_env,
            packs,
            top_level_mutable_syms,
            relative_imports,
            sym_taint: HashMap::new(),
            param_syms: HashSet::new(),
            dom_exec_element_syms: HashSet::new(),
            path_guarded_syms: HashSet::new(),
            missing_slash_path_syms: HashSet::new(),
            origin_guarded_syms: HashSet::new(),
            redirect_strict_guarded_syms: HashSet::new(),
            redirect_slash_only_syms: HashSet::new(),
            clobber_guarded_depth: 0,
            electron_url_guarded_depth: 0,
            proto_guarded_depth: 0,
            in_handler_depth: 0,
            in_webext_msg_handler_depth: 0,
            capture_bg_priv_sinks: false,
            findings: Vec::new(),
            custom_findings: Vec::new(),
            seen: HashSet::new(),
            custom_seen: HashSet::new(),
            imported_calls: Vec::new(),
            relays_untrusted_to_extension_bus: false,
            bg_priv_sinks_from_message: Vec::new(),
        }
    }

    pub(super) fn location_of(&self, span: Span) -> Location {
        self.unit
            .line_index
            .location(self.unit.source, TextSpan::new(span.start, span.end))
    }

    pub(super) fn snippet_of(&self, span: Span) -> String {
        let raw = self
            .unit
            .span_text(TextSpan::new(span.start, span.end))
            .trim();
        let single_line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if single_line.len() > 140 {
            let boundary = single_line.floor_char_boundary(137);
            format!("{}...", &single_line[..boundary])
        } else {
            single_line
        }
    }

    pub(super) fn resolve_ref_symbol(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        let ref_id = id.reference_id.get()?;
        self.unit
            .semantic
            .scoping()
            .get_reference(ref_id)
            .symbol_id()
    }

    pub(super) fn infer_sink_env(&self, default_env: RuntimeEnv) -> RuntimeEnv {
        if self.detected_env.active.contains(&default_env) {
            default_env
        } else if self.detected_env.primary != RuntimeEnv::Unknown {
            self.detected_env.primary
        } else {
            default_env
        }
    }

    pub(super) fn emit(
        &mut self,
        class: VulnClass,
        preferred_env: RuntimeEnv,
        span: Span,
        message: impl Into<String>,
        source_taint: Option<&TaintState>,
    ) {
        let loc = self.location_of(span);
        if !self.seen.insert((class.id(), loc.start.line)) {
            return;
        }
        let sink_snippet = self.snippet_of(span);
        let msg = message.into();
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
            label: msg.clone(),
            snippet: sink_snippet.clone(),
            location: loc,
        });
        self.findings.push(RawVulnerability {
            class,
            env: self.infer_sink_env(preferred_env),
            severity: class.default_severity(),
            confidence: class.default_confidence(),
            message: msg,
            location: loc,
            snippet: sink_snippet,
            trace,
        });
    }

    fn apply_guard(&mut self, g: ExtractedGuard) {
        match g.kind {
            GuardKind::Origin(sym) => {
                self.origin_guarded_syms.insert(sym);
            }
            GuardKind::PathStartsWith {
                sym,
                has_trailing_sep,
            } => {
                if has_trailing_sep {
                    self.missing_slash_path_syms.remove(&sym);
                    self.path_guarded_syms.insert(sym);
                } else {
                    self.missing_slash_path_syms.insert(sym);
                }
            }
            GuardKind::RedirectStrict(sym) => {
                self.redirect_slash_only_syms.remove(&sym);
                self.redirect_strict_guarded_syms.insert(sym);
            }
            GuardKind::RedirectSlashOnly(sym) => {
                if !self.redirect_strict_guarded_syms.contains(&sym) {
                    self.redirect_slash_only_syms.insert(sym);
                }
            }
            GuardKind::DomClobberSafe => {
                self.clobber_guarded_depth += 1;
            }
            GuardKind::ElectronUrlSafe => {
                self.electron_url_guarded_depth += 1;
            }
            GuardKind::PrototypeKey => {
                self.proto_guarded_depth += 1;
            }
        }
    }
}
