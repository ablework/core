use super::*;

impl<'a> Machine<'a> {
    // -- statements --------------------------------------------------------

    /// Defines every `var` declared anywhere in a function body before the
    /// body runs.
    ///
    /// `var` is function-scoped, so a declaration inside a switch case or a
    /// loop body is visible to the whole function. Statements execute in
    /// order, so without this pass a write in one case can run before the
    /// `var` in a sibling case has declared the name, and the write fails as
    /// an unknown name. Only `var` is collected here; `let` and `const` stay
    /// in the block scope that `hoist` gives them.
    pub(crate) fn hoist_function_vars(&mut self, statements: &'a [Statement<'a>], env: usize) {
        let mut names = Vec::new();
        collect_var_names(statements, &mut names);
        for name in names {
            if self.lookup_local(env, name).is_none() {
                self.define(env, name, Value::Undefined);
            }
        }
    }

    pub(crate) fn hoist(
        &mut self,
        statements: &'a [Statement<'a>],
        env: usize,
    ) -> Result<(), EvalError> {
        for statement in statements {
            match statement {
                Statement::FunctionDeclaration(function) => {
                    if let Some(id) = &function.id
                        && let Ok(value) = self.make_function(function, env)
                    {
                        self.define(env, id.name.as_str(), value);
                    }
                }
                Statement::VariableDeclaration(declaration) => {
                    // `var` is function-scoped even when it appears in a block,
                    // loop, or catch clause; only lexical declarations belong
                    // to the scope that physically contains them.
                    let target = if declaration.kind == VariableDeclarationKind::Var {
                        self.var_scope(env)
                    } else {
                        env
                    };
                    for declarator in &declaration.declarations {
                        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id
                            && self
                                .lookup_local(target, identifier.name.as_str())
                                .is_none()
                        {
                            self.define(target, identifier.name.as_str(), Value::Undefined);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub(crate) fn exec_statements(
        &mut self,
        statements: &'a [Statement<'a>],
        env: usize,
    ) -> Result<Flow, EvalError> {
        self.hoist(statements, env)?;
        for statement in statements {
            match self.exec_statement(statement, env)? {
                Flow::Normal => {}
                flow => return Ok(flow),
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_block(
        &mut self,
        block: &'a BlockStatement<'a>,
        env: usize,
    ) -> Result<Flow, EvalError> {
        let scope = self.push_scope(Some(env));
        self.exec_statements(&block.body, scope)
    }

    pub(crate) fn exec_statement(
        &mut self,
        statement: &'a Statement<'a>,
        env: usize,
    ) -> Result<Flow, EvalError> {
        self.tick()?;
        match statement {
            Statement::ExpressionStatement(statement) => {
                self.eval_expression(&statement.expression, env)?;
                Ok(Flow::Normal)
            }
            Statement::VariableDeclaration(declaration) => {
                self.exec_var_decl(declaration, env)?;
                Ok(Flow::Normal)
            }
            Statement::FunctionDeclaration(_) => Ok(Flow::Normal),
            Statement::ReturnStatement(statement) => {
                let value = match &statement.argument {
                    Some(argument) => self.eval_expression(argument, env)?,
                    None => Value::Undefined,
                };
                Ok(Flow::Return(value))
            }
            Statement::IfStatement(statement) => {
                let test = self.eval_expression(&statement.test, env)?;
                if self.try_truthy(test)? {
                    self.exec_statement(&statement.consequent, env)
                } else if let Some(alternate) = &statement.alternate {
                    self.exec_statement(alternate, env)
                } else {
                    Ok(Flow::Normal)
                }
            }
            Statement::BlockStatement(block) => self.exec_block(block, env),
            Statement::WhileStatement(statement) => self.exec_while(statement, env, None),
            Statement::DoWhileStatement(statement) => self.exec_do_while(statement, env, None),
            Statement::ForStatement(statement) => self.exec_for(statement, env, None),
            Statement::ForInStatement(statement) => self.exec_for_in(statement, env, None),
            Statement::ForOfStatement(statement) => self.exec_for_of(statement, env, None),
            Statement::BreakStatement(statement) => Ok(Flow::Break(
                statement.label.as_ref().map(|l| l.name.as_str().to_owned()),
            )),
            Statement::ContinueStatement(statement) => Ok(Flow::Continue(
                statement.label.as_ref().map(|l| l.name.as_str().to_owned()),
            )),
            Statement::ThrowStatement(statement) => {
                let value = self.eval_expression(&statement.argument, env)?;
                Err(EvalError::Thrown(value))
            }
            Statement::TryStatement(statement) => self.exec_try(statement, env),
            Statement::SwitchStatement(statement) => self.exec_switch(statement, env),
            Statement::WithStatement(statement) => {
                let obj = self.eval_expression(&statement.object, env)?;
                if !matches!(
                    obj,
                    Value::Object(_) | Value::Proxy(_) | Value::Array(_) | Value::Function(_)
                ) {
                    return Err(EvalError::unsupported("with non-object"));
                }
                let scope = self.push_with_scope(env, obj);
                self.exec_statement(&statement.body, scope)
            }
            Statement::LabeledStatement(statement) => {
                let lbl = statement.label.name.as_str();
                match &statement.body {
                    Statement::WhileStatement(w) => self.exec_while(w, env, Some(lbl)),
                    Statement::DoWhileStatement(dw) => self.exec_do_while(dw, env, Some(lbl)),
                    Statement::ForStatement(f) => self.exec_for(f, env, Some(lbl)),
                    Statement::ForInStatement(fi) => self.exec_for_in(fi, env, Some(lbl)),
                    Statement::ForOfStatement(fo) => self.exec_for_of(fo, env, Some(lbl)),
                    other => match self.exec_statement(other, env)? {
                        Flow::Break(Some(ref target)) if target == lbl => Ok(Flow::Normal),
                        flow => Ok(flow),
                    },
                }
            }
            Statement::EmptyStatement(_) | Statement::DebuggerStatement(_) => Ok(Flow::Normal),
            other => Err(EvalError::unsupported(format!("statement {other:?}"))),
        }
    }

    pub(crate) fn exec_var_decl(
        &mut self,
        declaration: &'a VariableDeclaration<'a>,
        env: usize,
    ) -> Result<(), EvalError> {
        let is_var = declaration.kind == VariableDeclarationKind::Var;
        let target = if is_var { self.var_scope(env) } else { env };
        for declarator in &declaration.declarations {
            let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                return Err(EvalError::unsupported("destructuring declaration"));
            };
            let name = identifier.name.as_str();
            match &declarator.init {
                Some(init) => {
                    let value = self.eval_expression(init, env)?;
                    self.define(target, name, value);
                }
                None => {
                    // In JS, `var x;` without an initializer preserves any
                    // existing binding of `x` in the same function/global scope.
                    if !(is_var
                        && self
                            .scopes
                            .get(target)
                            .is_some_and(|s| s.vars.contains_key(name)))
                    {
                        self.define(target, name, Value::Undefined);
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn exec_while(
        &mut self,
        statement: &'a WhileStatement<'a>,
        env: usize,
        label: Option<&str>,
    ) -> Result<Flow, EvalError> {
        loop {
            self.tick()?;
            let test = self.eval_expression(&statement.test, env)?;
            if !self.try_truthy(test)? {
                break;
            }
            match self.exec_statement(&statement.body, env)? {
                Flow::Normal => {}
                Flow::Continue(None) => {}
                Flow::Continue(Some(ref target)) if label == Some(target.as_str()) => {}
                Flow::Break(None) => break,
                Flow::Break(Some(ref target)) if label == Some(target.as_str()) => break,
                flow => return Ok(flow),
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_do_while(
        &mut self,
        statement: &'a DoWhileStatement<'a>,
        env: usize,
        label: Option<&str>,
    ) -> Result<Flow, EvalError> {
        loop {
            self.tick()?;
            match self.exec_statement(&statement.body, env)? {
                Flow::Normal => {}
                Flow::Continue(None) => {}
                Flow::Continue(Some(ref target)) if label == Some(target.as_str()) => {}
                Flow::Break(None) => break,
                Flow::Break(Some(ref target)) if label == Some(target.as_str()) => break,
                flow => return Ok(flow),
            }
            let test = self.eval_expression(&statement.test, env)?;
            if !self.try_truthy(test)? {
                break;
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_for(
        &mut self,
        statement: &'a ForStatement<'a>,
        env: usize,
        label: Option<&str>,
    ) -> Result<Flow, EvalError> {
        let scope = self.push_scope(Some(env));
        match &statement.init {
            Some(ForStatementInit::VariableDeclaration(declaration)) => {
                self.exec_var_decl(declaration, scope)?;
            }
            Some(init) => {
                let expression = init
                    .as_expression()
                    .ok_or_else(|| EvalError::unsupported("for-init"))?;
                self.eval_expression(expression, scope)?;
            }
            None => {}
        }
        loop {
            self.tick()?;
            if let Some(test) = &statement.test {
                let value = self.eval_expression(test, scope)?;
                if !self.try_truthy(value)? {
                    break;
                }
            }
            match self.exec_statement(&statement.body, scope)? {
                Flow::Normal => {}
                Flow::Continue(None) => {}
                Flow::Continue(Some(ref target)) if label == Some(target.as_str()) => {}
                Flow::Break(None) => break,
                Flow::Break(Some(ref target)) if label == Some(target.as_str()) => break,
                flow => return Ok(flow),
            }
            if let Some(update) = &statement.update {
                self.eval_expression(update, scope)?;
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_for_in(
        &mut self,
        statement: &'a ForInStatement<'a>,
        env: usize,
        label: Option<&str>,
    ) -> Result<Flow, EvalError> {
        let target_val = self.eval_expression(&statement.right, env)?;
        let keys: Vec<String> = match target_val {
            Value::Undefined | Value::Null => Vec::new(),
            Value::Object(_) | Value::Array(_) | Value::Proxy(_) => {
                let arr = self.call_builtin(Builtin::ReflectOwnKeys, vec![target_val])?;
                let Value::Array(id) = arr else {
                    return Err(EvalError::unsupported("for-in keys"));
                };
                let vals = self.arrays.get(id).cloned().unwrap_or_default();
                let mut out = Vec::with_capacity(vals.len());
                for v in vals {
                    out.push(self.to_string(v)?);
                }
                out
            }
            Value::Str(id) => {
                let len = self.strings.get(id).map_or(0, |s| s.chars().count());
                (0..len).map(|i| i.to_string()).collect()
            }
            Value::Bytes(id) => {
                let len = self.bytes.get(id).map_or(0, Vec::len);
                (0..len).map(|i| i.to_string()).collect()
            }
            _ => return Err(EvalError::unsupported("for-in target")),
        };
        for key in keys {
            self.tick()?;
            let key_val = self.intern(&key)?;
            let scope = self.push_scope(Some(env));
            match &statement.left {
                ForStatementLeft::VariableDeclaration(declaration) => {
                    let declarator = declaration
                        .declarations
                        .first()
                        .ok_or_else(|| EvalError::unsupported("empty for-in declaration"))?;
                    let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                        return Err(EvalError::unsupported("for-in pattern"));
                    };
                    let target = if declaration.kind == VariableDeclarationKind::Var {
                        self.var_scope(scope)
                    } else {
                        scope
                    };
                    self.define(target, identifier.name.as_str(), key_val);
                }
                ForStatementLeft::AssignmentTargetIdentifier(id) => {
                    if !self.assign_ident(scope, id.name.as_str(), key_val)? {
                        self.define(0, id.name.as_str(), key_val);
                    }
                }
                _ => return Err(EvalError::unsupported("for-in target")),
            }
            match self.exec_statement(&statement.body, scope)? {
                Flow::Normal => {}
                Flow::Continue(None) => {}
                Flow::Continue(Some(ref target)) if label == Some(target.as_str()) => {}
                Flow::Break(None) => break,
                Flow::Break(Some(ref target)) if label == Some(target.as_str()) => break,
                flow => return Ok(flow),
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_for_of(
        &mut self,
        statement: &'a ForOfStatement<'a>,
        env: usize,
        label: Option<&str>,
    ) -> Result<Flow, EvalError> {
        let iterable = self.eval_expression(&statement.right, env)?;
        let values = match iterable {
            Value::Array(id) => self.arrays.get(id).cloned().unwrap_or_default(),
            Value::Str(id) => {
                let text = self.strings.get(id).cloned().unwrap_or_default();
                let mut chars = Vec::with_capacity(text.chars().count());
                for ch in text.chars() {
                    self.strings.push(ch.to_string());
                    chars.push(Value::Str(self.strings.len() - 1));
                }
                chars
            }
            _ => return Err(EvalError::unsupported("for-of iterable")),
        };
        for value in values {
            self.tick()?;
            let scope = self.push_scope(Some(env));
            match &statement.left {
                ForStatementLeft::VariableDeclaration(declaration) => {
                    let declarator = declaration
                        .declarations
                        .first()
                        .ok_or_else(|| EvalError::unsupported("empty for-of declaration"))?;
                    let BindingPattern::BindingIdentifier(identifier) = &declarator.id else {
                        return Err(EvalError::unsupported("for-of pattern"));
                    };
                    let target = if declaration.kind == VariableDeclarationKind::Var {
                        self.var_scope(scope)
                    } else {
                        scope
                    };
                    self.define(target, identifier.name.as_str(), value);
                }
                _ => return Err(EvalError::unsupported("for-of target")),
            }
            match self.exec_statement(&statement.body, scope)? {
                Flow::Normal => {}
                Flow::Continue(None) => {}
                Flow::Continue(Some(ref target)) if label == Some(target.as_str()) => {}
                Flow::Break(None) => break,
                Flow::Break(Some(ref target)) if label == Some(target.as_str()) => break,
                flow => return Ok(flow),
            }
        }
        Ok(Flow::Normal)
    }

    pub(crate) fn exec_try(
        &mut self,
        statement: &'a TryStatement<'a>,
        env: usize,
    ) -> Result<Flow, EvalError> {
        let outcome = match self.exec_block(&statement.block, env) {
            Ok(flow) => Ok(flow),
            Err(EvalError::Thrown(value)) => {
                if let Some(handler) = &statement.handler {
                    let scope = self.push_scope(Some(env));
                    if let Some(param) = &handler.param {
                        let BindingPattern::BindingIdentifier(identifier) = &param.pattern else {
                            return Err(EvalError::unsupported("catch pattern"));
                        };
                        self.define(scope, identifier.name.as_str(), value);
                    }
                    self.exec_statements(&handler.body.body, scope)
                } else {
                    Err(EvalError::Thrown(value))
                }
            }
            Err(error) => return Err(error),
        };
        if let Some(finalizer) = &statement.finalizer {
            let fin_flow = self.exec_block(finalizer, env)?;
            if !matches!(fin_flow, Flow::Normal) {
                return Ok(fin_flow);
            }
        }
        outcome
    }

    pub(crate) fn exec_switch(
        &mut self,
        statement: &'a SwitchStatement<'a>,
        env: usize,
    ) -> Result<Flow, EvalError> {
        let discriminant = self.eval_expression(&statement.discriminant, env)?;
        let mut start = None;
        let mut default = None;
        for (index, case) in statement.cases.iter().enumerate() {
            match &case.test {
                Some(test) => {
                    // Case tests run in source order until one matches. Tests
                    // after the match are unreachable and must not run: a
                    // folded dispatcher path only covers the selected branch.
                    if start.is_none() {
                        let value = self.eval_expression(test, env)?;
                        if self.try_strict_eq(discriminant, value)? {
                            start = Some(index);
                        }
                    }
                }
                None => {
                    if default.is_none() {
                        default = Some(index);
                    }
                }
            }
        }
        let Some(mut index) = start.or(default) else {
            return Ok(Flow::Normal);
        };
        let scope = self.push_scope(Some(env));
        while index < statement.cases.len() {
            let case = &statement.cases[index];
            self.hoist(&case.consequent, scope)?;
            for consequent in &case.consequent {
                match self.exec_statement(consequent, scope)? {
                    Flow::Normal => {}
                    Flow::Break(None) => return Ok(Flow::Normal),
                    flow => return Ok(flow),
                }
            }
            index += 1;
        }
        Ok(Flow::Normal)
    }
}

pub(crate) fn collect_var_names<'a>(statements: &'a [Statement<'a>], names: &mut Vec<&'a str>) {
    for statement in statements {
        collect_var_statement(statement, names);
    }
}

pub(crate) fn collect_var_declaration<'a>(
    declaration: &'a VariableDeclaration<'a>,
    names: &mut Vec<&'a str>,
) {
    if declaration.kind != VariableDeclarationKind::Var {
        return;
    }
    for declarator in &declaration.declarations {
        if let BindingPattern::BindingIdentifier(identifier) = &declarator.id {
            names.push(identifier.name.as_str());
        }
    }
}

pub(crate) fn collect_var_statement<'a>(statement: &'a Statement<'a>, names: &mut Vec<&'a str>) {
    match statement {
        Statement::VariableDeclaration(declaration) => collect_var_declaration(declaration, names),
        Statement::BlockStatement(block) => collect_var_names(&block.body, names),
        Statement::IfStatement(statement) => {
            collect_var_statement(&statement.consequent, names);
            if let Some(alternate) = &statement.alternate {
                collect_var_statement(alternate, names);
            }
        }
        Statement::WhileStatement(statement) => collect_var_statement(&statement.body, names),
        Statement::DoWhileStatement(statement) => collect_var_statement(&statement.body, names),
        Statement::ForStatement(statement) => {
            if let Some(ForStatementInit::VariableDeclaration(declaration)) = &statement.init {
                collect_var_declaration(declaration, names);
            }
            collect_var_statement(&statement.body, names);
        }
        Statement::ForInStatement(statement) => {
            if let ForStatementLeft::VariableDeclaration(declaration) = &statement.left {
                collect_var_declaration(declaration, names);
            }
            collect_var_statement(&statement.body, names);
        }
        Statement::ForOfStatement(statement) => {
            if let ForStatementLeft::VariableDeclaration(declaration) = &statement.left {
                collect_var_declaration(declaration, names);
            }
            collect_var_statement(&statement.body, names);
        }
        Statement::SwitchStatement(statement) => {
            for case in &statement.cases {
                collect_var_names(&case.consequent, names);
            }
        }
        Statement::TryStatement(statement) => {
            collect_var_names(&statement.block.body, names);
            if let Some(handler) = &statement.handler {
                collect_var_names(&handler.body.body, names);
            }
            if let Some(finalizer) = &statement.finalizer {
                collect_var_names(&finalizer.body, names);
            }
        }
        Statement::LabeledStatement(statement) => collect_var_statement(&statement.body, names),
        Statement::WithStatement(statement) => collect_var_statement(&statement.body, names),
        _ => {}
    }
}
