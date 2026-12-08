use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
static NEXT_ALIAS_SCOPE_ID: AtomicUsize = AtomicUsize::new(1);

/// Alias bindings for one lexical scope.
///
/// Obfuscators reuse short alias names such as `_0x11d4a6` in every function,
/// so a program-wide "one binding" rule misses most calls. Resolving per scope
/// keeps that safety property locally: within a scope a name resolves to the
/// single binding that scope declares, and an outer alias is visible only when
/// no inner scope binds the same name.
#[derive(Default)]
pub(crate) struct AliasScope {
    /// Stable identity for caching across Vec reallocations.
    pub(crate) id: usize,
    /// Binding count for each name declared directly in this scope.
    pub(crate) bindings: BTreeMap<String, usize>,
    /// `name = root` initializers, before uniqueness and mutation filtering.
    pub(crate) aliases: BTreeMap<String, Vec<String>>,
}

impl AliasScope {
    pub(crate) fn for_program(program: &Program<'_>) -> Self {
        let mut scan = ScopeScan::default();
        scan.visit_statements(&program.body);
        let mut mutations = MutationScan::default();
        mutations.visit_program(program);
        scan.finish(&mutations.names)
    }

    pub(crate) fn for_function(function: &Function<'_>) -> Self {
        let mut scan = ScopeScan::default();
        scan.visit_parameters(&function.params);
        if let Some(body) = &function.body {
            scan.visit_function_body(body);
        }
        let mut mutations = MutationScan::default();
        mutations.visit_function(function, ScopeFlags::empty());
        scan.finish(&mutations.names)
    }

    pub(crate) fn for_arrow(function: &ArrowFunctionExpression<'_>) -> Self {
        let mut scan = ScopeScan::default();
        scan.visit_parameters(&function.params);
        if let ArrowFunctionBody::FunctionBody(body) = &function.body {
            scan.visit_function_body(body);
        }
        let mut mutations = MutationScan::default();
        mutations.visit_arrow_function_expression(function);
        scan.finish(&mutations.names)
    }

    /// Returns the alias target when the name has exactly one binding, one
    /// initializer, and no later assignment in this scope.
    pub(crate) fn alias(&self, name: &str) -> Option<&str> {
        if self.bindings.get(name) != Some(&1) {
            return None;
        }
        let targets = self.aliases.get(name)?;
        if targets.len() == 1 {
            Some(targets[0].as_str())
        } else {
            None
        }
    }
}

/// Collects bindings and alias initializers for one scope without descending
/// into nested functions, which introduce their own scope.
///
/// `javascript-obfuscator` uses `const` on modern targets and `var` on legacy
/// ones. A `var` or `let` alias is only safe to resolve when it is never
/// reassigned, so mutation detection runs over the whole subtree.
#[derive(Default)]
pub(crate) struct ScopeScan {
    pub(crate) bindings: BTreeMap<String, usize>,
    pub(crate) aliases: BTreeMap<String, Vec<String>>,
}

impl ScopeScan {
    pub(crate) fn finish(mut self, mutations: &BTreeSet<String>) -> AliasScope {
        self.aliases
            .retain(|name, _| self.bindings.get(name) == Some(&1) && !mutations.contains(name));
        AliasScope {
            id: NEXT_ALIAS_SCOPE_ID.fetch_add(1, Ordering::Relaxed),
            bindings: self.bindings,
            aliases: self.aliases,
        }
    }

    pub(crate) fn visit_parameters(&mut self, parameters: &FormalParameters<'_>) {
        for parameter in &parameters.items {
            self.visit_binding_pattern(&parameter.pattern);
        }
    }

    pub(crate) fn visit_statements(&mut self, statements: &[Statement<'_>]) {
        for statement in statements {
            self.visit_statement(statement);
        }
    }
}

impl<'a> Visit<'a> for ScopeScan {
    fn visit_binding_identifier(&mut self, identifier: &BindingIdentifier<'a>) {
        *self
            .bindings
            .entry(identifier.name.as_str().to_owned())
            .or_default() += 1;
    }

    // Nested functions declare their own bindings, but a function
    // declaration's name is bound in the enclosing scope.
    fn visit_function(&mut self, function: &Function<'a>, _flags: ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
        {
            self.visit_binding_identifier(id);
        }
    }

    fn visit_arrow_function_expression(&mut self, _function: &ArrowFunctionExpression<'a>) {}

    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                continue;
            };
            let Some(target) = declarator.init.as_ref().and_then(simple_identifier) else {
                continue;
            };
            self.aliases
                .entry(identifier.name.as_str().to_owned())
                .or_default()
                .push(target.to_owned());
        }
        walk::walk_variable_declaration(self, declaration);
    }
}

/// Names assigned or updated anywhere in one scope, including nested
/// functions. A `var` is function-scoped, so a write from an inner closure
/// invalidates the alias just like a write in the outer body. Over-approximating
/// (rejecting a same-named binding in another scope) only costs folding
/// opportunities, never correctness.
#[derive(Default)]
pub(crate) struct MutationScan {
    pub(crate) names: BTreeSet<String>,
}

impl<'a> Visit<'a> for MutationScan {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        if let Some(name) = crate::util::assignment_root(&assignment.left) {
            self.names.insert(name.to_owned());
        }
        walk::walk_assignment_expression(self, assignment);
    }

    fn visit_update_expression(&mut self, update: &UpdateExpression<'a>) {
        if let Some(name) = simple_root(&update.argument) {
            self.names.insert(name.to_owned());
        }
        walk::walk_update_expression(self, update);
    }
}

pub(crate) fn simple_root<'a>(target: &'a SimpleAssignmentTarget<'a>) -> Option<&'a str> {
    match target {
        SimpleAssignmentTarget::AssignmentTargetIdentifier(identifier) => {
            Some(identifier.name.as_str())
        }
        SimpleAssignmentTarget::StaticMemberExpression(member) => member_root(&member.object),
        SimpleAssignmentTarget::ComputedMemberExpression(member) => member_root(&member.object),
        _ => None,
    }
}

pub(crate) fn member_root<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier.name.as_str()),
        Expression::StaticMemberExpression(member) => member_root(&member.object),
        Expression::ComputedMemberExpression(member) => member_root(&member.object),
        Expression::ParenthesizedExpression(paren) => member_root(&paren.expression),
        _ => None,
    }
}

pub(crate) fn simple_identifier<'a>(expression: &'a Expression<'a>) -> Option<&'a str> {
    match expression {
        Expression::Identifier(identifier) => Some(identifier.name.as_str()),
        Expression::ParenthesizedExpression(paren) => simple_identifier(&paren.expression),
        _ => None,
    }
}

/// Bindings whose initializer is an identifier chain ending at a function
/// declaration or an allowed global. Reading one cannot run code, so an alias
/// of an alias can be removed once it loses its last reader.
pub(crate) fn quiet_aliases(
    program: &Program<'_>,
    functions: &BTreeMap<String, Vec<&Function<'_>>>,
) -> BTreeSet<String> {
    let mut aliases = BTreeSet::new();
    loop {
        let mut scan = AliasScan {
            aliases: &aliases,
            functions,
            found: BTreeSet::new(),
        };
        scan.visit_program(program);
        let added: Vec<String> = scan.found.difference(&aliases).cloned().collect();
        if added.is_empty() {
            return aliases;
        }
        aliases.extend(added);
    }
}

pub(crate) struct AliasScan<'s, 'a> {
    pub(crate) aliases: &'s BTreeSet<String>,
    pub(crate) functions: &'s BTreeMap<String, Vec<&'a Function<'a>>>,
    pub(crate) found: BTreeSet<String>,
}

impl<'a> Visit<'a> for AliasScan<'_, 'a> {
    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                continue;
            };
            let Some(Expression::Identifier(target)) = declarator.init.as_ref() else {
                continue;
            };
            let target = target.name.as_str();
            if self.aliases.contains(target)
                || self.functions.contains_key(target)
                || is_allowed_global(target)
            {
                self.found.insert(identifier.name.as_str().to_owned());
            }
        }
        walk::walk_variable_declaration(self, declaration);
    }
}
