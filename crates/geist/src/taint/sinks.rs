//! Environment-specific vulnerability sinks and callback registrations.

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};
use prism::ast_util::{object_property, string_value};

use crate::env::RuntimeEnv;
use crate::model::VulnClass;

use super::expr::{
    call_method_leaf, contains_sensitive_keyword, exposes_raw_ipc_listener,
    first_param_is_request_like, first_param_symbol, has_shell_true_option, is_http_client_callee,
    is_passthrough_identity_fn, nth_param_symbol,
};
use super::guards::{OriginGuardAudit, audit_postmessage_origin_guard};
use super::packs_eval::CustomSite;
use super::{ImportedSinkCall, ImportedTaintArg, TaintAnalyzer, TaintState};

impl<'a, 'ast> TaintAnalyzer<'a, 'ast> {
    pub(super) fn emit_open_redirect(
        &mut self,
        span: Span,
        expr: &Expression<'ast>,
        taint: &TaintState,
        sink_name: &str,
    ) {
        if let Expression::Identifier(id) = expr
            && let Some(sym) = self.resolve_ref_symbol(id)
        {
            if self.redirect_strict_guarded_syms.contains(&sym) {
                return;
            }
            if self.redirect_slash_only_syms.contains(&sym) {
                self.emit(
                    VulnClass::OpenRedirect,
                    RuntimeEnv::Browser,
                    span,
                    format!(
                        "Bypassable `startsWith(\"/\")` redirect guard on {} reaches `{sink_name}` (allows protocol-relative `//evil.com` or `/\\evil.com`)",
                        taint.label
                    ),
                    Some(taint),
                );
                return;
            }
        }
        self.emit(
            VulnClass::OpenRedirect,
            RuntimeEnv::Browser,
            span,
            format!(
                "Untrusted URL from {} passed to browser navigation sink `{sink_name}`",
                taint.label
            ),
            Some(taint),
        );
    }

    pub(super) fn check_new_expression(&mut self, new_expr: &NewExpression<'ast>) {
        let canonical = self
            .bindings
            .canonical_expr(&new_expr.callee)
            .unwrap_or_default();

        self.eval_custom_rules_at(&CustomSite::New {
            callee: &canonical,
            args: &new_expr.arguments,
            span: new_expr.span,
        });

        if (canonical == "Function" || canonical.ends_with(".Function"))
            && let Some(last_arg) = new_expr.arguments.last().and_then(Argument::as_expression)
            && let Some(taint) = self.unsanitized_taint(last_arg, VulnClass::CodeInjection)
        {
            self.emit(
                VulnClass::CodeInjection,
                RuntimeEnv::Unknown,
                new_expr.span,
                format!(
                    "Untrusted code from {} passed to `new Function`",
                    taint.label
                ),
                Some(&taint),
            );
            return;
        }

        if matches!(
            canonical.as_str(),
            "Worker" | "SharedWorker" | "window.Worker"
        ) && let Some(arg0) = new_expr.arguments.first().and_then(Argument::as_expression)
            && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::DomXss)
        {
            self.emit(
                VulnClass::DomXss,
                RuntimeEnv::Browser,
                new_expr.span,
                format!(
                    "Untrusted script URL from {} passed to `new {canonical}`",
                    taint.label
                ),
                Some(&taint),
            );
            return;
        }

        // Electron BrowserWindow({ webPreferences: { ... } })
        if (canonical == "BrowserWindow" || canonical.ends_with(".BrowserWindow"))
            && let Some(Expression::ObjectExpression(opts)) =
                new_expr.arguments.first().and_then(Argument::as_expression)
            && let Some(Expression::ObjectExpression(wp)) = object_property(opts, "webPreferences")
        {
            let unsafe_flags = [
                (
                    "nodeIntegration",
                    true,
                    "enables Node.js APIs directly inside renderer",
                ),
                (
                    "contextIsolation",
                    false,
                    "disables context isolation between preload and page",
                ),
                (
                    "sandbox",
                    false,
                    "disables Chromium OS sandbox for renderer",
                ),
                (
                    "webSecurity",
                    false,
                    "disables Same-Origin Policy inside BrowserWindow",
                ),
            ];
            let mut bad = Vec::new();
            for (flag, bad_val, _why) in unsafe_flags {
                if let Some(Expression::BooleanLiteral(b)) = object_property(wp, flag)
                    && b.value == bad_val
                {
                    bad.push(format!("{flag}: {bad_val}"));
                }
            }
            if !bad.is_empty() {
                self.emit(
                    VulnClass::ElectronSecurity,
                    RuntimeEnv::Electron,
                    new_expr.span,
                    format!(
                        "Insecure Electron `BrowserWindow.webPreferences`: {}",
                        bad.join(", ")
                    ),
                    None,
                );
            }
        }
    }

    pub(super) fn check_tagged_template(&mut self, tagged: &TaggedTemplateExpression<'ast>) {
        let canonical = self
            .bindings
            .canonical_expr(&tagged.tag)
            .unwrap_or_default();
        if canonical == "Bun.$" || canonical == "$" {
            for expr in &tagged.quasi.expressions {
                if let Some(taint) = self.unsanitized_taint(expr, VulnClass::CommandInjection) {
                    self.emit(
                        VulnClass::CommandInjection,
                        RuntimeEnv::Bun,
                        tagged.span,
                        format!(
                            "Untrusted interpolation from {} in `Bun.$` shell template",
                            taint.label
                        ),
                        Some(&taint),
                    );
                    break;
                }
            }
        }
    }

    pub(super) fn handle_call(&mut self, call: &CallExpression<'ast>) {
        let canonical = self
            .bindings
            .canonical_expr(&call.callee)
            .unwrap_or_default();

        if self.try_handle_callback_registration(call, &canonical) {
            return;
        }

        self.visit_expression(&call.callee);
        for arg in &call.arguments {
            if let Some(e) = arg.as_expression() {
                self.visit_expression(e);
            }
        }

        self.eval_custom_rules_at(&CustomSite::Call {
            callee: &canonical,
            args: &call.arguments,
            span: call.span,
        });

        // Track cross-file calls to relatively imported functions
        if let Expression::Identifier(id) = &call.callee
            && let Some(sym) = self.resolve_ref_symbol(id)
            && let Some((mod_spec, imported_name)) = self.relative_imports.get(&sym).cloned()
        {
            let mut tainted_args = Vec::new();
            for (idx, arg) in call.arguments.iter().enumerate() {
                if let Some(expr) = arg.as_expression()
                    && let Some(taint) = self.eval_expr_taint(expr)
                {
                    tainted_args.push((
                        idx,
                        ImportedTaintArg {
                            label: taint.label,
                            steps: taint.steps,
                            sanitized: taint.sanitized.into_iter().collect(),
                        },
                    ));
                }
            }
            if !tainted_args.is_empty() {
                self.imported_calls.push(ImportedSinkCall {
                    module_specifier: mod_spec,
                    imported_name,
                    tainted_args,
                    location: self.location_of(call.span),
                    snippet: self.snippet_of(call.span),
                });
            }
        }

        // WebExtension relay from untrusted DOM / postMessage into runtime bus
        if matches!(
            canonical.as_str(),
            "chrome.runtime.sendMessage" | "browser.runtime.sendMessage"
        ) && call.arguments.iter().any(|a| {
            a.as_expression()
                .and_then(|e| self.eval_expr_taint(e))
                .is_some()
        }) {
            self.relays_untrusted_to_extension_bus = true;
        }

        // Electron contextBridge.exposeInMainWorld checks
        if canonical == "contextBridge.exposeInMainWorld"
            || canonical.ends_with(".exposeInMainWorld")
        {
            self.check_electron_context_bridge(call);
            return;
        }

        // Electron shell.openExternal
        if canonical == "shell.openExternal" || canonical.ends_with(".shell.openExternal") {
            if self.electron_url_guarded_depth == 0
                && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::ElectronSecurity)
            {
                self.emit(
                    VulnClass::ElectronSecurity,
                    RuntimeEnv::Electron,
                    call.span,
                    format!(
                        "Untrusted URL from {} passed to `shell.openExternal` without strict `https:`/`http:` scheme verification",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return;
        }

        // Trusted Types policy inspection
        if canonical == "trustedTypes.createPolicy"
            || canonical == "window.trustedTypes.createPolicy"
            || canonical.ends_with(".createPolicy")
        {
            self.check_trusted_types_policy(call);
            return;
        }

        // WebExtension privileged sinks
        self.check_webext_sink(call, &canonical);

        // DOM XSS & HTML/script sinks (also match chained receivers like `new DOMParser().parseFromString` or `getElementById(...).setHTMLUnsafe`)
        let leaf_name = call_method_leaf(&call.callee);
        if matches!(
            canonical.as_str(),
            "document.write"
                | "document.writeln"
                | "window.document.write"
                | "navigator.serviceWorker.register"
        ) || matches!(
            leaf_name,
            Some(
                "createContextualFragment"
                    | "setHTMLUnsafe"
                    | "parseFromString"
                    | "bypassSecurityTrustHtml"
                    | "bypassSecurityTrustScript"
                    | "bypassSecurityTrustUrl"
                    | "bypassSecurityTrustResourceUrl"
            )
        ) {
            if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::DomXss)
            {
                let sink_desc = if canonical.is_empty() {
                    leaf_name.unwrap_or("dom-sink")
                } else {
                    canonical.as_str()
                };
                self.emit(
                    VulnClass::DomXss,
                    RuntimeEnv::Browser,
                    call.span,
                    format!(
                        "Untrusted payload from {} passed to `{sink_desc}`",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return;
        }
        if leaf_name == Some("insertAdjacentHTML") {
            if let Some(arg1) = call.arguments.get(1).and_then(Argument::as_expression)
                && let Some(taint) = self.unsanitized_taint(arg1, VulnClass::DomXss)
            {
                self.emit(
                    VulnClass::DomXss,
                    RuntimeEnv::Browser,
                    call.span,
                    format!(
                        "Untrusted HTML from {} passed to `insertAdjacentHTML`",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return;
        }

        // Open Redirect calls
        if matches!(
            canonical.as_str(),
            "location.assign"
                | "location.replace"
                | "window.location.assign"
                | "window.location.replace"
                | "window.open"
        ) || canonical.ends_with(".redirect")
        {
            if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::OpenRedirect)
            {
                self.emit_open_redirect(call.span, arg0, &taint, &canonical);
            }
            return;
        }

        // Code Injection calls
        if canonical == "eval"
            || canonical == "Function"
            || canonical == "setTimeout"
            || canonical == "setInterval"
            || canonical.ends_with(".runInNewContext")
            || canonical.ends_with(".runInThisContext")
            || canonical.ends_with(".runInContext")
        {
            let target_arg = if canonical == "Function" {
                call.arguments.last()
            } else {
                call.arguments.first()
            };
            if let Some(expr) = target_arg.and_then(Argument::as_expression)
                && !matches!(
                    expr,
                    Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
                )
                && let Some(taint) = self.unsanitized_taint(expr, VulnClass::CodeInjection)
            {
                self.emit(
                    VulnClass::CodeInjection,
                    RuntimeEnv::Node,
                    call.span,
                    format!(
                        "Untrusted expression from {} passed to `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return;
        }

        // Command Injection calls (Node & Bun)
        if self.check_command_sink(call, &canonical) {
            return;
        }

        // SQL Injection calls (Node & Bun SQLite)
        if (canonical.ends_with(".query")
            || canonical.ends_with(".exec")
            || canonical.ends_with(".raw")
            || canonical.ends_with(".run"))
            && !canonical.contains("child_process")
            && !canonical.starts_with("exec")
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
            && string_value(arg0).is_none()
            && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::SqlInjection)
            && taint.dynamic_sql_expr
        {
            let env = if self.detected_env.active.contains(&RuntimeEnv::Bun) {
                RuntimeEnv::Bun
            } else {
                RuntimeEnv::Node
            };
            self.emit(
                VulnClass::SqlInjection,
                env,
                call.span,
                format!(
                    "Dynamically constructed SQL query with {} passed to `{canonical}`",
                    taint.label
                ),
                Some(&taint),
            );
            return;
        }

        // Path Traversal calls (Node fs & Bun.file/Bun.write)
        if (matches!(
            canonical.as_str(),
            "Bun.file"
                | "Bun.write"
                | "fs.readFile"
                | "fs.readFileSync"
                | "fs.writeFile"
                | "fs.writeFileSync"
                | "fs.createReadStream"
                | "node:fs.readFile"
                | "node:fs.readFileSync"
                | "fs/promises.readFile"
                | "fs/promises.writeFile"
        ) || canonical.ends_with(".readFile")
            || canonical.ends_with(".readFileSync")
            || canonical.ends_with(".writeFile")
            || canonical.ends_with(".writeFileSync"))
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
            && !self.is_path_guarded_expr(arg0)
            && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::PathTraversal)
        {
            let missing_slash = match arg0 {
                Expression::Identifier(id) => self
                    .resolve_ref_symbol(id)
                    .is_some_and(|s| self.missing_slash_path_syms.contains(&s)),
                _ => false,
            };
            let env = if canonical.starts_with("Bun.") {
                RuntimeEnv::Bun
            } else if self.detected_env.primary == RuntimeEnv::Electron {
                RuntimeEnv::Electron
            } else {
                RuntimeEnv::Node
            };
            let msg = if missing_slash {
                format!(
                    "Bypassable `startsWith(baseDir)` path check (missing trailing `/`) on {} passed to `{canonical}`",
                    taint.label
                )
            } else {
                format!(
                    "Untrusted filesystem path from {} passed to `{canonical}` without containment guard",
                    taint.label
                )
            };
            self.emit(VulnClass::PathTraversal, env, call.span, msg, Some(&taint));
            return;
        }

        // CSPT (Client-Side Path Traversal) & SSRF (`fetch`, `axios`, `needle`, `got`, `superagent`, `http`)
        if (is_http_client_callee(&canonical) || canonical == "request")
            && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
        {
            // CSPT: relative path literal starting with `/` embedding unencoded user input
            if let Some(cspt_taint) =
                self.unsanitized_taint(arg0, VulnClass::ClientSidePathTraversal)
                && cspt_taint.cspt_path_expr
            {
                self.emit(
                        VulnClass::ClientSidePathTraversal,
                        RuntimeEnv::Browser,
                        call.span,
                        format!(
                            "Unencoded user input from {} interpolated into client-side API path `{canonical}` (CSPT -> CSRF risk)",
                            cspt_taint.label
                        ),
                        Some(&cspt_taint),
                    );
                return;
            }

            // SSRF on Node / Bun
            if (self.detected_env.active.contains(&RuntimeEnv::Node)
                || self.detected_env.active.contains(&RuntimeEnv::Bun))
                && !self.is_path_guarded_expr(arg0)
                && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::Ssrf)
                && !taint.cspt_path_expr
            {
                self.emit(
                    VulnClass::Ssrf,
                    self.detected_env.primary,
                    call.span,
                    format!(
                        "Untrusted server-side URL from {} passed to `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
                return;
            }

            // DOM Clobbering into fetch
            if let Some(taint) = self.eval_expr_taint(arg0)
                && taint.clobber_source
                && self.clobber_guarded_depth == 0
            {
                self.emit(
                    VulnClass::DomClobbering,
                    RuntimeEnv::Browser,
                    call.span,
                    format!(
                        "Clobberable global from {} passed to `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
                return;
            }
        }

        // Prototype pollution helper merge / Object.assign
        if matches!(
            canonical.as_str(),
            "Object.assign" | "merge" | "deepMerge" | "_.merge"
        ) && self.proto_guarded_depth == 0
            && let Some(arg1) = call.arguments.get(1).and_then(Argument::as_expression)
            && let Some(taint) = self.unsanitized_taint(arg1, VulnClass::PrototypePollution)
        {
            self.emit(
                VulnClass::PrototypePollution,
                RuntimeEnv::Node,
                call.span,
                format!(
                    "Untrusted object from {} merged via `{canonical}` without prototype key filtering",
                    taint.label
                ),
                Some(&taint),
            );
            return;
        }

        // Sensitive Web Storage leaks (`localStorage.setItem` / `sessionStorage.setItem`)
        if matches!(
            canonical.as_str(),
            "localStorage.setItem" | "sessionStorage.setItem" | "window.localStorage.setItem"
        ) && let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
            && let Some(arg1) = call.arguments.get(1).and_then(Argument::as_expression)
        {
            let key_sensitive = string_value(arg0)
                .is_some_and(|k| contains_sensitive_keyword(&k.to_ascii_lowercase()));
            let val_taint = self.eval_expr_taint(arg1);
            let val_sensitive = val_taint.as_ref().is_some_and(|t| t.sensitive_hint);
            if key_sensitive || val_sensitive {
                self.emit(
                    VulnClass::SensitiveStorageLeak,
                    RuntimeEnv::Browser,
                    call.span,
                    format!("Sensitive credential/token written to `{canonical}`"),
                    val_taint.as_ref(),
                );
            }
        }
    }

    fn check_trusted_types_policy(&mut self, call: &CallExpression<'ast>) {
        let Some(Expression::ObjectExpression(obj)) =
            call.arguments.get(1).and_then(Argument::as_expression)
        else {
            return;
        };
        for prop_name in ["createHTML", "createScript", "createScriptURL"] {
            if let Some(handler) = object_property(obj, prop_name)
                && is_passthrough_identity_fn(handler)
            {
                self.emit(
                    VulnClass::UnsafeTrustedTypes,
                    RuntimeEnv::Browser,
                    handler.span(),
                    format!(
                        "Trusted Types `{prop_name}` passes raw input through without sanitization"
                    ),
                    None,
                );
                return;
            }
        }
    }

    fn check_electron_context_bridge(&mut self, call: &CallExpression<'ast>) {
        let Some(Expression::ObjectExpression(api_obj)) =
            call.arguments.get(1).and_then(Argument::as_expression)
        else {
            return;
        };
        for prop in &api_obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            let canon_raw = self.bindings.canonical_expr(&p.value).unwrap_or_default();
            let canon = canon_raw.strip_prefix("electron.").unwrap_or(&canon_raw);
            if matches!(
                canon,
                "ipcRenderer" | "ipcRenderer.send" | "ipcRenderer.invoke" | "ipcRenderer.sendSync"
            ) {
                self.emit(
                    VulnClass::ElectronSecurity,
                    RuntimeEnv::Electron,
                    p.span,
                    format!(
                        "Preload `contextBridge.exposeInMainWorld` exposes raw `{canon}` to untrusted renderer"
                    ),
                    None,
                );
                return;
            }
            // Exposing raw callback to `ipcRenderer.on(ch, cb)` leaks IpcRendererEvent (`event.sender`)
            if exposes_raw_ipc_listener(&p.value, &self.bindings) {
                self.emit(
                    VulnClass::ElectronSecurity,
                    RuntimeEnv::Electron,
                    p.span,
                    "Preload `contextBridge` forwards raw callback to `ipcRenderer.on`, leaking `IpcRendererEvent` to renderer",
                    None,
                );
                return;
            }
        }
    }

    fn check_command_sink(&mut self, call: &CallExpression<'ast>, canonical: &str) -> bool {
        if matches!(canonical, "Bun.spawn" | "Bun.spawnSync") {
            let Some(arg0) = call.arguments.first().and_then(Argument::as_expression) else {
                return true;
            };
            if let Expression::ArrayExpression(arr) = arg0 {
                let first_elem = arr
                    .elements
                    .first()
                    .and_then(ArrayExpressionElement::as_expression);
                let first_lit = first_elem.and_then(string_value);
                if let Some(cmd_name) = first_lit {
                    let is_shell = matches!(
                        cmd_name.as_str(),
                        "sh" | "bash"
                            | "zsh"
                            | "/bin/sh"
                            | "/bin/bash"
                            | "cmd"
                            | "cmd.exe"
                            | "powershell"
                    );
                    if !is_shell {
                        let shell_opt = call
                            .arguments
                            .get(1)
                            .and_then(Argument::as_expression)
                            .is_some_and(has_shell_true_option);
                        if !shell_opt {
                            return true;
                        }
                    }
                }
                for elem in arr
                    .elements
                    .iter()
                    .filter_map(ArrayExpressionElement::as_expression)
                {
                    if let Some(taint) = self.unsanitized_taint(elem, VulnClass::CommandInjection) {
                        self.emit(
                            VulnClass::CommandInjection,
                            RuntimeEnv::Bun,
                            call.span,
                            format!(
                                "Untrusted command element from {} passed to `{canonical}`",
                                taint.label
                            ),
                            Some(&taint),
                        );
                        return true;
                    }
                }
            } else if let Some(taint) = self.unsanitized_taint(arg0, VulnClass::CommandInjection) {
                self.emit(
                    VulnClass::CommandInjection,
                    RuntimeEnv::Bun,
                    call.span,
                    format!(
                        "Untrusted command from {} passed to `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return true;
        }

        let is_shell_exec = matches!(
            canonical,
            "child_process.exec"
                | "child_process.execSync"
                | "node:child_process.exec"
                | "node:child_process.execSync"
        );
        let is_spawn_like = matches!(
            canonical,
            "child_process.spawn"
                | "child_process.spawnSync"
                | "child_process.execFile"
                | "node:child_process.spawn"
                | "node:child_process.spawnSync"
                | "node:child_process.execFile"
        );
        if is_shell_exec || is_spawn_like {
            let shell_true = call
                .arguments
                .get(2)
                .or_else(|| call.arguments.get(1))
                .and_then(Argument::as_expression)
                .is_some_and(has_shell_true_option);

            if is_shell_exec || shell_true {
                for arg in &call.arguments {
                    if let Some(expr) = arg.as_expression()
                        && let Some(taint) =
                            self.unsanitized_taint(expr, VulnClass::CommandInjection)
                    {
                        self.emit(
                            VulnClass::CommandInjection,
                            RuntimeEnv::Node,
                            call.span,
                            format!(
                                "Untrusted command input from {} reaches `{canonical}`",
                                taint.label
                            ),
                            Some(&taint),
                        );
                        return true;
                    }
                }
            } else if let Some(arg0) = call.arguments.first().and_then(Argument::as_expression)
                && let Some(taint) = self.unsanitized_taint(arg0, VulnClass::CommandInjection)
            {
                self.emit(
                    VulnClass::CommandInjection,
                    RuntimeEnv::Node,
                    call.span,
                    format!(
                        "Untrusted executable path from {} passed to `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
            }
            return true;
        }

        false
    }

    fn check_webext_sink(&mut self, call: &CallExpression<'ast>, canonical: &str) {
        let is_webext_priv = matches!(
            canonical,
            "chrome.scripting.executeScript"
                | "browser.scripting.executeScript"
                | "chrome.tabs.executeScript"
                | "browser.tabs.executeScript"
                | "chrome.tabs.update"
                | "browser.tabs.update"
                | "chrome.tabs.create"
                | "browser.tabs.create"
                | "chrome.downloads.download"
                | "browser.downloads.download"
                | "chrome.runtime.sendNativeMessage"
                | "browser.runtime.sendNativeMessage"
                | "chrome.cookies.get"
                | "chrome.cookies.getAll"
        );
        if !is_webext_priv {
            return;
        }

        for arg in &call.arguments {
            if let Some(expr) = arg.as_expression()
                && let Some(taint) =
                    self.unsanitized_taint(expr, VulnClass::ExtensionPrivilegeEscalation)
            {
                if self.capture_bg_priv_sinks && self.in_webext_msg_handler_depth > 0 {
                    self.bg_priv_sinks_from_message.push((
                        self.location_of(call.span),
                        canonical.to_string(),
                        self.snippet_of(call.span),
                    ));
                }
                if let Some(sender_sym) = taint.from_webext_sender
                    && self.origin_guarded_syms.contains(&sender_sym)
                {
                    return;
                }
                self.emit(
                    VulnClass::ExtensionPrivilegeEscalation,
                    RuntimeEnv::WebExtension,
                    call.span,
                    format!(
                        "Unauthenticated extension message from {} reaches privileged API `{canonical}`",
                        taint.label
                    ),
                    Some(&taint),
                );
                return;
            }
        }
    }

    fn try_handle_callback_registration(
        &mut self,
        call: &CallExpression<'ast>,
        canonical: &str,
    ) -> bool {
        // A. window.addEventListener("message", fn)
        if canonical.ends_with("addEventListener")
            && call
                .arguments
                .first()
                .and_then(Argument::as_expression)
                .and_then(string_value)
                .as_deref()
                == Some("message")
        {
            self.visit_expression(&call.callee);
            if let Some(cb) = call.arguments.get(1).and_then(Argument::as_expression) {
                let param_sym = first_param_symbol(cb);
                let audit = audit_postmessage_origin_guard(cb, self);
                let guarded = matches!(audit, OriginGuardAudit::Strict);
                match audit {
                    OriginGuardAudit::Strict => {}
                    OriginGuardAudit::Bypassable(reason) => {
                        self.emit(
                            VulnClass::PostMessageOrigin,
                            RuntimeEnv::Browser,
                            call.span,
                            format!("Bypassable `postMessage` origin check: {reason}"),
                            None,
                        );
                    }
                    OriginGuardAudit::Missing => {
                        self.emit(
                            VulnClass::PostMessageOrigin,
                            RuntimeEnv::Browser,
                            call.span,
                            "Window `message` listener processes cross-origin messages without strict `event.origin` validation",
                            None,
                        );
                    }
                }
                let saved_origin = self.origin_guarded_syms.clone();
                if guarded && let Some(sym) = param_sym {
                    self.origin_guarded_syms.insert(sym);
                }
                let taint_info = if guarded {
                    None
                } else {
                    Some((
                        "window postMessage `event`".to_string(),
                        RuntimeEnv::Browser,
                        None,
                    ))
                };
                match cb {
                    Expression::ArrowFunctionExpression(a) => self.visit_arrow(a, taint_info, &[]),
                    Expression::FunctionExpression(f) => self.visit_function(f, taint_info, &[]),
                    other => self.visit_expression(other),
                }
                self.origin_guarded_syms = saved_origin;
            }
            return true;
        }

        // B. WebExtension onMessageExternal / onMessage
        if canonical.ends_with("onMessageExternal.addListener")
            || canonical.ends_with("onMessage.addListener")
        {
            let is_external = canonical.contains("onMessageExternal");
            self.visit_expression(&call.callee);
            if let Some(cb) = call.arguments.first().and_then(Argument::as_expression) {
                let sender_sym = nth_param_symbol(cb, 1);
                let label = if is_external {
                    "chrome.runtime.onMessageExternal message"
                } else {
                    "chrome.runtime.onMessage message"
                }
                .to_string();
                let seed = Some((label, RuntimeEnv::WebExtension, sender_sym));
                if !is_external {
                    self.in_webext_msg_handler_depth += 1;
                    self.capture_bg_priv_sinks = true;
                }
                match cb {
                    Expression::ArrowFunctionExpression(a) => self.visit_arrow(a, seed, &[]),
                    Expression::FunctionExpression(f) => self.visit_function(f, seed, &[]),
                    other => self.visit_expression(other),
                }
                if !is_external {
                    self.in_webext_msg_handler_depth -= 1;
                }
            }
            return true;
        }

        // C. Electron ipcMain.handle / ipcMain.on
        if canonical.ends_with("ipcMain.handle") || canonical.ends_with("ipcMain.on") {
            self.visit_expression(&call.callee);
            if let Some(cb) = call.arguments.get(1).and_then(Argument::as_expression) {
                let mut tainted = Vec::new();
                let params_opt = match cb {
                    Expression::ArrowFunctionExpression(a) => Some(&a.params),
                    Expression::FunctionExpression(f) => Some(&f.params),
                    _ => None,
                };
                if let Some(params) = params_opt {
                    for idx in 1..params.items.len() {
                        tainted.push((
                            idx,
                            TaintState::from_source(
                                format!("Electron IPC renderer argument #{idx}"),
                                self.snippet_of(params.items[idx].span),
                                self.location_of(params.items[idx].span),
                            ),
                        ));
                    }
                }
                match cb {
                    Expression::ArrowFunctionExpression(a) => self.visit_arrow(a, None, &tainted),
                    Expression::FunctionExpression(f) => self.visit_function(f, None, &tainted),
                    other => self.visit_expression(other),
                }
            }
            return true;
        }

        // D. Express / Fastify / http.createServer route handlers (never hijack HTTP client calls like `axios.get` or `needle.get`)
        if !is_http_client_callee(canonical)
            && (canonical.ends_with(".get")
                || canonical.ends_with(".post")
                || canonical.ends_with(".put")
                || canonical.ends_with(".delete")
                || canonical.ends_with(".patch")
                || canonical.ends_with(".use")
                || canonical.ends_with("createServer"))
        {
            self.visit_expression(&call.callee);
            for arg in &call.arguments {
                let Some(expr) = arg.as_expression() else {
                    continue;
                };
                match expr {
                    Expression::ArrowFunctionExpression(a) => {
                        let seed = first_param_is_request_like(&a.params)
                            .then(|| ("HTTP route request".to_string(), RuntimeEnv::Node, None));
                        self.visit_arrow(a, seed, &[]);
                    }
                    Expression::FunctionExpression(f) => {
                        let seed = first_param_is_request_like(&f.params)
                            .then(|| ("HTTP route request".to_string(), RuntimeEnv::Node, None));
                        self.visit_function(f, seed, &[]);
                    }
                    other => self.visit_expression(other),
                }
            }
            return true;
        }

        // E. Bun.serve({ fetch(req) { ... } })
        if canonical == "Bun.serve" {
            self.visit_expression(&call.callee);
            for arg in &call.arguments {
                let Some(expr) = arg.as_expression() else {
                    continue;
                };
                if let Expression::ObjectExpression(obj) = expr {
                    for prop in &obj.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = prop {
                            match &p.value {
                                Expression::FunctionExpression(f) => {
                                    self.visit_function(
                                        f,
                                        Some((
                                            "Bun.serve HTTP request".into(),
                                            RuntimeEnv::Bun,
                                            None,
                                        )),
                                        &[],
                                    );
                                }
                                Expression::ArrowFunctionExpression(a) => {
                                    self.visit_arrow(
                                        a,
                                        Some((
                                            "Bun.serve HTTP request".into(),
                                            RuntimeEnv::Bun,
                                            None,
                                        )),
                                        &[],
                                    );
                                }
                                other => self.visit_expression(other),
                            }
                        }
                    }
                } else {
                    self.visit_expression(expr);
                }
            }
            return true;
        }

        false
    }
}
