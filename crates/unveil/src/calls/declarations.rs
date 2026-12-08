use super::*;

pub(crate) fn collect_declarations<'a>(
    program: &'a Program<'a>,
) -> BTreeMap<String, Vec<&'a Function<'a>>> {
    let mut writes = MutationScan::default();
    writes.visit_program(program);
    let mut scan = DeclScan {
        functions: BTreeMap::new(),
        mutated: writes.names,
    };
    scan.visit_program(program);
    scan.functions
}

pub(crate) struct DeclScan<'a> {
    pub(crate) functions: BTreeMap<String, Vec<&'a Function<'a>>>,
    pub(crate) mutated: BTreeSet<String>,
}

impl<'a> Visit<'a> for DeclScan<'a> {
    fn visit_function(&mut self, function: &Function<'a>, flags: ScopeFlags) {
        if function.r#type == FunctionType::FunctionDeclaration
            && let Some(id) = &function.id
        {
            let name = id.name.as_str().to_owned();
            let function = self.alloc(function);
            self.functions.entry(name).or_default().push(function);
        }
        walk::walk_function(self, function, flags);
    }

    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
            && let Some(init) = &declarator.init
        {
            let name = identifier.name.as_str();
            if !self.mutated.contains(name)
                && let Expression::FunctionExpression(function) = crate::util::strip_parens(init)
            {
                let function = self.alloc(function.as_ref());
                self.functions
                    .entry(name.to_owned())
                    .or_default()
                    .push(function);
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

/// Collects variable bindings and the subset initialised with an object or
/// array literal (a candidate memo table).
#[derive(Default)]
pub(crate) struct BindingScan {
    pub(crate) bindings: BTreeSet<String>,
    pub(crate) tables: BTreeSet<String>,
}

impl<'a> Visit<'a> for BindingScan {
    fn visit_variable_declarator(&mut self, declarator: &VariableDeclarator<'a>) {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
            let name = identifier.name.as_str().to_owned();
            self.bindings.insert(name.clone());
            if declarator.init.as_ref().is_some_and(is_table_initializer) {
                self.tables.insert(name);
            }
        }
        walk::walk_variable_declarator(self, declarator);
    }
}

pub(crate) fn collect_tables(program: &Program<'_>) -> BTreeSet<String> {
    let mut scan = BindingScan::default();
    scan.visit_program(program);
    scan.tables
}

pub(crate) fn collect_bindings(program: &Program<'_>) -> BTreeSet<String> {
    let mut scan = BindingScan::default();
    scan.visit_program(program);
    scan.bindings
}

/// Span key that identifies one function declaration.
pub(crate) type DeclKey = (u32, u32);

pub(crate) fn declaration_key(function: &Function<'_>) -> DeclKey {
    (function.span.start, function.span.end)
}

/// Depth bound for following recursive dispatcher paths. Each level can fan
/// out, so this stays small; a refusal only loses a fold.
pub(crate) const MAX_RECURSIVE_PATH_DEPTH: usize = 16;
