//! Statically desugars `with (staticObj) { ... }` when the target binding is
//! an immutable object literal (or proxy without a `has` trap) whose own keys
//! are completely known, restoring lexical scope visibility for `oxc_semantic`
//! and downstream constant propagation.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::{Semantic, SymbolId};
use oxc_span::{GetSpan, Span};

use crate::edits::Edit;
use crate::transform::Stats;
use crate::util::{is_identifier_name, static_key, strip_parens};
use prism::SyntaxUnit;

pub fn run(unit: &SyntaxUnit<'_, '_>, edits: &mut Vec<Edit>, stats: &mut Stats) {
    if !unit.source.contains("with") {
        return;
    }
    let mut collect = TargetCollect {
        semantic: unit.semantic,
        targets: BTreeMap::new(),
    };
    collect.visit_program(unit.program);
    if collect.targets.is_empty() {
        return;
    }
    let mut pass = WithDesugarPass {
        semantic: unit.semantic,
        targets: &collect.targets,
        edits,
        stats,
    };
    pass.visit_program(unit.program);
}

struct TargetInfo {
    name: String,
    keys: BTreeSet<String>,
}

struct TargetCollect<'a, 'b> {
    semantic: &'b Semantic<'a>,
    targets: BTreeMap<SymbolId, TargetInfo>,
}

impl<'a> TargetCollect<'a, '_> {
    fn extract_static_keys(expr: &Expression<'_>) -> Option<BTreeSet<String>> {
        match strip_parens(expr) {
            Expression::ObjectExpression(obj) => static_object_keys(obj),
            Expression::NewExpression(ne)
                if matches!(strip_parens(&ne.callee), Expression::Identifier(id) if id.name.as_str() == "Proxy")
                    && ne.arguments.len() == 2 =>
            {
                let target = ne.arguments[0].as_expression()?;
                let handler = ne.arguments[1].as_expression()?;
                let Expression::ObjectExpression(handler_obj) = strip_parens(handler) else {
                    return None;
                };
                // A custom `has` trap can claim/hide arbitrary names beyond `target` own keys.
                let handler_has_trap = handler_obj.properties.iter().any(|p| match p {
                    ObjectPropertyKind::ObjectProperty(prop) => {
                        static_key(&prop.key).as_deref() == Some("has")
                    }
                    ObjectPropertyKind::SpreadProperty(_) => true,
                });
                if handler_has_trap {
                    return None;
                }
                let Expression::ObjectExpression(target_obj) = strip_parens(target) else {
                    return None;
                };
                static_object_keys(target_obj)
            }
            _ => None,
        }
    }
}

fn static_object_keys(obj: &ObjectExpression<'_>) -> Option<BTreeSet<String>> {
    let mut keys = BTreeSet::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(prop) = prop else {
            return None;
        };
        if prop.computed {
            return None;
        }
        let key = static_key(&prop.key)?;
        keys.insert(key);
    }
    (!keys.is_empty()).then_some(keys)
}

impl<'a> Visit<'a> for TargetCollect<'a, '_> {
    fn visit_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(id) = &decl.id
            && let Some(sym) = id.symbol_id.get()
            && !self
                .semantic
                .scoping()
                .get_resolved_references(sym)
                .any(|r| r.is_write())
            && let Some(init) = &decl.init
            && let Some(keys) = Self::extract_static_keys(init)
        {
            self.targets.insert(
                sym,
                TargetInfo {
                    name: id.name.as_str().to_owned(),
                    keys,
                },
            );
        }
        walk::walk_variable_declarator(self, decl);
    }
}

struct WithDesugarPass<'a, 'b> {
    semantic: &'b Semantic<'a>,
    targets: &'b BTreeMap<SymbolId, TargetInfo>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
}

impl<'a> Visit<'a> for WithDesugarPass<'a, '_> {
    fn visit_with_statement(&mut self, stmt: &WithStatement<'a>) {
        if let Expression::Identifier(obj_id) = strip_parens(&stmt.object)
            && let Some(ref_id) = obj_id.reference_id.get()
            && let Some(sym) = self.semantic.scoping().get_reference(ref_id).symbol_id()
            && let Some(info) = self.targets.get(&sym)
        {
            let mut safety = BodySafetyScan::default();
            safety.visit_statement(&stmt.body);
            if !safety.unsafe_construct
                && !safety.local_decls.contains(&info.name)
                && !safety.prop_mutated.contains(&info.name)
            {
                let header_span = Span::new(stmt.span.start, stmt.body.span().start);
                if matches!(stmt.body, Statement::BlockStatement(_)) {
                    self.edits
                        .push(Edit::new(header_span.start, header_span.end, ""));
                } else {
                    self.edits
                        .push(Edit::new(header_span.start, header_span.end, "{ "));
                    self.edits
                        .push(Edit::new(stmt.span.end, stmt.span.end, " }"));
                }
                let mut rewriter = BodyRewriter {
                    obj_name: &info.name,
                    keys: &info.keys,
                    local_decls: &safety.local_decls,
                    edits: self.edits,
                    stats: self.stats,
                    skip_destructure: false,
                };
                rewriter.visit_statement(&stmt.body);
                self.stats.objects += 1;
                return;
            }
        }
        walk::walk_with_statement(self, stmt);
    }
}

#[derive(Default)]
struct BodySafetyScan {
    unsafe_construct: bool,
    local_decls: BTreeSet<String>,
    prop_mutated: BTreeSet<String>,
}

impl<'a> Visit<'a> for BodySafetyScan {
    fn visit_with_statement(&mut self, _stmt: &WithStatement<'a>) {
        self.unsafe_construct = true;
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        if matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "eval") {
            self.unsafe_construct = true;
            return;
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_binding_identifier(&mut self, id: &BindingIdentifier<'a>) {
        self.local_decls.insert(id.name.as_str().to_owned());
    }

    fn visit_unary_expression(&mut self, unary: &UnaryExpression<'a>) {
        if unary.operator == oxc_syntax::operator::UnaryOperator::Delete {
            match strip_parens(&unary.argument) {
                Expression::StaticMemberExpression(m) => {
                    if let Expression::Identifier(id) = strip_parens(&m.object) {
                        self.prop_mutated.insert(id.name.as_str().to_owned());
                    }
                }
                Expression::ComputedMemberExpression(m) => {
                    if let Expression::Identifier(id) = strip_parens(&m.object) {
                        self.prop_mutated.insert(id.name.as_str().to_owned());
                    }
                }
                _ => {}
            }
        }
        walk::walk_unary_expression(self, unary);
    }

    fn visit_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        match &assign.left {
            AssignmentTarget::StaticMemberExpression(m) => {
                if let Expression::Identifier(id) = strip_parens(&m.object) {
                    self.prop_mutated.insert(id.name.as_str().to_owned());
                }
            }
            AssignmentTarget::ComputedMemberExpression(m) => {
                if let Expression::Identifier(id) = strip_parens(&m.object) {
                    self.prop_mutated.insert(id.name.as_str().to_owned());
                }
            }
            _ => {}
        }
        walk::walk_assignment_expression(self, assign);
    }
}

struct BodyRewriter<'a, 'b> {
    obj_name: &'a str,
    keys: &'b BTreeSet<String>,
    local_decls: &'b BTreeSet<String>,
    edits: &'b mut Vec<Edit>,
    stats: &'b mut Stats,
    skip_destructure: bool,
}

impl BodyRewriter<'_, '_> {
    fn can_rewrite(&self, name: &str) -> bool {
        !matches!(name, "this" | "arguments" | "eval")
            && self.keys.contains(name)
            && !self.local_decls.contains(name)
    }

    fn member_access(&self, key: &str) -> String {
        if is_identifier_name(key) && !crate::util::is_js_reserved_word(key) {
            format!("{}.{key}", self.obj_name)
        } else {
            let quoted = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned());
            format!("{}[{quoted}]", self.obj_name)
        }
    }
}

impl<'a> Visit<'a> for BodyRewriter<'_, '_> {
    fn visit_object_property(&mut self, prop: &ObjectProperty<'a>) {
        if prop.shorthand
            && let Expression::Identifier(id) = &prop.value
            && self.can_rewrite(id.name.as_str())
        {
            let access = self.member_access(id.name.as_str());
            self.edits.push(Edit::new(
                id.span.start,
                id.span.end,
                format!("{}: {access}", id.name.as_str()),
            ));
            self.stats.objects += 1;
            return;
        }
        walk::walk_object_property(self, prop);
    }

    fn visit_assignment_target_property_identifier(
        &mut self,
        ident: &AssignmentTargetPropertyIdentifier<'a>,
    ) {
        // Destructuring target shorthand `{ k } = x`: skip rewriting to avoid malformed assignment target.
        let prev = self.skip_destructure;
        self.skip_destructure = true;
        walk::walk_assignment_target_property_identifier(self, ident);
        self.skip_destructure = prev;
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
        if let AssignmentTarget::AssignmentTargetIdentifier(id) = target
            && self.can_rewrite(id.name.as_str())
        {
            let access = self.member_access(id.name.as_str());
            self.edits
                .push(Edit::new(id.span.start, id.span.end, access));
            self.stats.objects += 1;
            return;
        }
        walk::walk_assignment_target(self, target);
    }

    fn visit_simple_assignment_target(&mut self, target: &SimpleAssignmentTarget<'a>) {
        if let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = target
            && self.can_rewrite(id.name.as_str())
        {
            let access = self.member_access(id.name.as_str());
            self.edits
                .push(Edit::new(id.span.start, id.span.end, access));
            self.stats.objects += 1;
            return;
        }
        walk::walk_simple_assignment_target(self, target);
    }

    fn visit_identifier_reference(&mut self, id: &IdentifierReference<'a>) {
        if !self.skip_destructure && self.can_rewrite(id.name.as_str()) {
            let access = self.member_access(id.name.as_str());
            self.edits
                .push(Edit::new(id.span.start, id.span.end, access));
            self.stats.objects += 1;
        }
    }
}
