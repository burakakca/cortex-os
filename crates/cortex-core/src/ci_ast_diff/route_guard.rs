//! Route-Guard AST Structural Delta Evaluator (`AC-05.2`, `DF-314-36`, `max_fanout_files = 200`).
//!
//! Evaluates route registrations across `BASE` and `HEAD`, recognizing scoped router-level
//! `router.use(<auth>)` middleware inheritance across same/descendant lexical blocks, chained
//! registrations (`router.use(requireAuth).get("/billing", h)`), and callback-nested mounts
//! (`router.use("/v1", sub => { sub.get("/admin", h); })`) while never inheriting from sibling or
//! conditional `if`/`else`/`try` branches or mismatched receivers/mount prefixes.

#![forbid(unsafe_code)]

use super::is_function_node_kind;
use super::tokenizer::try_strip_string_delimiters;
use crate::ast_synthesis::{AstRuleViolation, detect_ast_language_from_path};
use ast_grep_core::{Doc, Node};
use ast_grep_language::Language;

const HTTP_ROUTE_METHODS: &[&str] = &["get", "post", "put", "delete", "patch", "all", "use"];
const PUBLIC_PROBE_ROUTE_PREFIXES: &[&str] = &["/health", "/ready", "/live", "/metrics", "/public"];

const KNOWN_AUTH_GUARD_TOKEN_SEQS: &[&[&str]] = &[
    &["require", "auth"],
    &["verify", "session"],
    &["auth", "middleware"],
    &["authenticate"],
    &["require", "role"],
    &["verify", "token"],
    &["ensure", "authenticated"],
    &["with", "auth"],
    &["use", "guards"],
    &["auth", "guard"],
    &["jwt", "guard"],
];

fn is_negated_auth_guard_token(tok: &str) -> bool {
    let base = tok.strip_suffix("auth").unwrap_or(tok);
    tok.starts_with("unauth")
        || matches!(
            base,
            "no" | "not"
                | "non"
                | "skip"
                | "without"
                | "bypass"
                | "disable"
                | "disabled"
                | "ignore"
                | "ignored"
                | "anon"
                | "anonymous"
                | "noop"
                | "mock"
                | "fake"
                | "stub"
                | "dummy"
        )
}

fn is_comment_node_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "line_comment" | "block_comment")
}

fn is_ident_node_kind(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "property_identifier" | "field_identifier" | "type_identifier"
    )
}

fn is_ignored_guard_kind(kind: &str) -> bool {
    is_comment_node_kind(kind)
        || matches!(
            kind,
            "string"
                | "string_literal"
                | "string_fragment"
                | "template_string"
                | "raw_string_literal"
                | "interpreted_string_literal"
                | "regex"
                | "regex_pattern"
                | "char_literal"
                | "number"
                | "integer"
                | "float"
                | "object"
                | "object_pattern"
                | "pair"
                | "dictionary"
                | "struct_expression"
                | "composite_literal"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
                | "keyword_argument"
                | "assignment_expression"
                | "binary_expression"
                | "unary_expression"
        )
}

fn is_isolated_branch_kind(kind: &str) -> bool {
    matches!(
        kind,
        "if_statement"
            | "if_expression"
            | "ternary_expression"
            | "conditional_expression"
            | "try_statement"
            | "switch_body"
            | "match_block"
            | "binary_expression"
            | "logical_expression"
            | "boolean_operator"
    )
}

fn is_block_scope_kind(kind: &str) -> bool {
    matches!(
        kind,
        "statement_block"
            | "block"
            | "else_clause"
            | "elif_clause"
            | "catch_clause"
            | "except_clause"
            | "finally_clause"
            | "switch_case"
            | "switch_default"
            | "match_arm"
            | "for_statement"
            | "for_in_statement"
            | "for_of_statement"
            | "for_expression"
            | "while_statement"
            | "while_expression"
            | "do_statement"
            | "loop_expression"
            | "with_statement"
    )
}

fn first_named_non_comment<'t, D: Doc>(node: &Node<'t, D>) -> Option<Node<'t, D>> {
    node.children()
        .find(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
}

fn call_callee<'t, D: Doc>(node: &Node<'t, D>) -> Option<Node<'t, D>> {
    node.field("function")
        .or_else(|| first_named_non_comment(node))
}

fn call_args_node<'t, D: Doc>(node: &Node<'t, D>) -> Option<Node<'t, D>> {
    node.field("arguments").or_else(|| {
        node.children()
            .find(|c| matches!(c.kind().as_ref(), "arguments" | "argument_list"))
    })
}

fn member_obj_and_prop<'t, D: Doc>(node: &Node<'t, D>) -> Option<(Node<'t, D>, Node<'t, D>)> {
    match node.kind().as_ref() {
        "member_expression" => Some((node.field("object")?, node.field("property")?)),
        "attribute" => Some((node.field("object")?, node.field("attribute")?)),
        "selector_expression" => Some((node.field("operand")?, node.field("field")?)),
        "field_expression" => Some((node.field("value")?, node.field("field")?)),
        _ => None,
    }
}

fn extract_route_literal_from_arg<D: Doc>(arg: &Node<'_, D>) -> Option<String> {
    let kind = arg.kind();
    let is_str = matches!(
        kind.as_ref(),
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "template_string"
    );
    if !is_str
        || (kind == "template_string"
            && arg.children().any(|c| c.kind() == "template_substitution"))
    {
        return None;
    }
    let raw = arg.text();
    let trimmed = raw.trim();
    // Reject Python f-strings (`f"/..."`, `rf"/..."`) since they are dynamic interpolated paths.
    let prefix = trimmed.split(['"', '\'', '`', '#']).next().unwrap_or("");
    if prefix.bytes().any(|b| b.eq_ignore_ascii_case(&b'f')) {
        return None;
    }
    try_strip_string_delimiters(trimmed).map(|inner| inner.trim().to_string())
}

fn route_matches_prefix(route_path: &str, raw_prefix: &str) -> bool {
    if route_path.contains("..") {
        return false;
    }
    if raw_prefix == "/" {
        return route_path.starts_with('/');
    }
    let prefix = raw_prefix.trim_end_matches('/');
    !prefix.is_empty()
        && (route_path == prefix
            || route_path
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with('/') || tail.starts_with('?')))
}

fn is_exempt_public_probe_route_call_ast<D: Doc>(node: &Node<'_, D>) -> bool {
    let Some(first_arg) = call_args_node(node).and_then(|a| first_named_non_comment(&a)) else {
        return false;
    };
    let Some(route_path) = extract_route_literal_from_arg(&first_arg) else {
        return false;
    };
    PUBLIC_PROBE_ROUTE_PREFIXES
        .iter()
        .any(|prefix| route_matches_prefix(&route_path, prefix))
}

fn split_ident_tokens(raw_ident: &str) -> Vec<String> {
    let (mut tokens, mut current) = (Vec::new(), String::new());
    let chars: Vec<char> = raw_ident.trim().chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let prev_lower_or_digit =
            i > 0 && (chars[i - 1].is_ascii_lowercase() || chars[i - 1].is_ascii_digit());
        let acronym_end = i > 0
            && chars[i - 1].is_ascii_uppercase()
            && i + 1 < chars.len()
            && chars[i + 1].is_ascii_lowercase();
        if !current.is_empty() && ch.is_ascii_uppercase() && (prev_lower_or_digit || acronym_end) {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn ident_matches_auth_guard(raw_ident: &str) -> bool {
    let tokens = split_ident_tokens(raw_ident);
    if tokens.is_empty() || tokens.iter().any(|t| is_negated_auth_guard_token(t)) {
        return false;
    }
    if tokens.len() == 1
        && KNOWN_AUTH_GUARD_TOKEN_SEQS
            .iter()
            .any(|seq| seq.concat() == tokens[0])
    {
        return true;
    }
    KNOWN_AUTH_GUARD_TOKEN_SEQS.iter().any(|seq| {
        tokens.len() >= seq.len()
            && tokens
                .windows(seq.len())
                .any(|w| w.iter().zip(seq.iter()).all(|(a, b)| a == b))
    })
}

fn is_route_receiver_norm(receiver_norm: &str, callback_bindings: &[CallbackBinding]) -> bool {
    if callback_bindings
        .iter()
        .any(|b| b.param_norm == receiver_norm)
    {
        return true;
    }
    let raw_tail = receiver_norm
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|s| !s.is_empty())
        .unwrap_or("");
    raw_tail.to_ascii_lowercase().ends_with("router")
        || split_ident_tokens(raw_tail)
            .last()
            .is_some_and(|t| matches!(t.as_str(), "router" | "app" | "route"))
}

/// Unwrap chained route-builder calls (`router.use(requireAuth).get(...)`,
/// `app.get(...).post(...)`, `router.route("/x").get(...)`) back to the underlying receiver.
fn unwrap_chained_route_receiver<'t, D: Doc>(node: Node<'t, D>) -> (Node<'t, D>, bool) {
    let mut cur = node;
    let mut chained = false;
    loop {
        if cur.kind() == "parenthesized_expression"
            && let Some(inner) = first_named_non_comment(&cur)
        {
            cur = inner;
            continue;
        }
        if matches!(cur.kind().as_ref(), "call_expression" | "call")
            && let Some(callee) = call_callee(&cur)
            && let Some((inner_obj, inner_prop)) = member_obj_and_prop(&callee)
        {
            let m = inner_prop.text().trim().to_ascii_lowercase();
            if HTTP_ROUTE_METHODS.contains(&m.as_str()) || m == "route" {
                cur = inner_obj;
                chained = true;
                continue;
            }
        }
        return (cur, chained);
    }
}

struct ParsedRouteCall {
    receiver_norm: String,
    method: String,
    method_byte_start: usize,
    is_chained: bool,
    prop_line: usize,
    prop_col: usize,
}

fn route_registration_method_ast<D: Doc>(
    node: &Node<'_, D>,
    callback_bindings: &[CallbackBinding],
) -> Option<ParsedRouteCall> {
    let callee = call_callee(node)?;
    let (obj, prop) = member_obj_and_prop(&callee)?;
    let method_low = prop.text().trim().to_ascii_lowercase();
    if !HTTP_ROUTE_METHODS.contains(&method_low.as_str()) {
        return None;
    }
    let (root_receiver, is_chained) = unwrap_chained_route_receiver(obj);
    let receiver_norm: String = root_receiver
        .text()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !is_route_receiver_norm(&receiver_norm, callback_bindings) {
        return None;
    }
    let prop_pos = prop.start_pos();
    Some(ParsedRouteCall {
        receiver_norm,
        method: method_low,
        method_byte_start: prop.range().start,
        is_chained,
        prop_line: prop_pos.line() + 1,
        prop_col: prop_pos.column(&prop) + 1,
    })
}

fn ast_callee_matches_auth_guard<D: Doc>(node: &Node<'_, D>) -> bool {
    let kind = node.kind();
    if is_ignored_guard_kind(&kind) {
        return false;
    }
    if is_ident_node_kind(&kind) {
        return ident_matches_auth_guard(&node.text());
    }
    if let Some((_, prop)) = member_obj_and_prop(node) {
        return ast_callee_matches_auth_guard(&prop);
    }
    match kind.as_ref() {
        "parenthesized_expression" => {
            first_named_non_comment(node).is_some_and(|inner| ast_callee_matches_auth_guard(&inner))
        }
        "call_expression" | "call" => {
            call_callee(node).is_some_and(|c| ast_callee_matches_auth_guard(&c))
        }
        _ => false,
    }
}

fn ast_subtree_has_auth_guard<D: Doc>(node: &Node<'_, D>, in_inline_handler_body: bool) -> bool {
    let kind = node.kind();
    if is_ignored_guard_kind(&kind) {
        return false;
    }
    if is_function_node_kind(&kind) {
        return node
            .children()
            .any(|c| ast_subtree_has_auth_guard(&c, true));
    }
    if in_inline_handler_body {
        return (matches!(kind.as_ref(), "call_expression" | "call")
            && call_callee(node).is_some_and(|c| ast_callee_matches_auth_guard(&c)))
            || node
                .children()
                .any(|c| ast_subtree_has_auth_guard(&c, true));
    }
    match kind.as_ref() {
        "call_expression" | "call" => {
            call_callee(node).is_some_and(|c| ast_callee_matches_auth_guard(&c))
        }
        "member_expression" | "attribute" | "selector_expression" | "field_expression" => {
            ast_callee_matches_auth_guard(node)
        }
        k if is_ident_node_kind(k) => ident_matches_auth_guard(&node.text()),
        _ => node
            .children()
            .any(|c| ast_subtree_has_auth_guard(&c, false)),
    }
}

fn terminal_handler_arg_has_auth_guard<D: Doc>(node: &Node<'_, D>) -> bool {
    let kind = node.kind();
    if is_ignored_guard_kind(&kind) {
        return false;
    }
    if is_function_node_kind(&kind) {
        return ast_subtree_has_auth_guard(node, true);
    }
    if kind == "parenthesized_expression" {
        return first_named_non_comment(node)
            .is_some_and(|i| terminal_handler_arg_has_auth_guard(&i));
    }
    if matches!(kind.as_ref(), "call_expression" | "call") {
        if call_callee(node).is_some_and(|c| ast_callee_matches_auth_guard(&c)) {
            return true;
        }
        return call_args_node(node).is_some_and(|args| {
            args.children()
                .filter(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
                .any(|arg| terminal_handler_arg_has_auth_guard(&arg))
        });
    }
    false
}

fn route_args_have_auth_guard<D: Doc>(method: &str, args_node: &Node<'_, D>) -> bool {
    let args: Vec<_> = args_node
        .children()
        .filter(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
        .collect();
    if args.is_empty() {
        return false;
    }
    if method == "use" {
        return args
            .iter()
            .any(|arg| ast_subtree_has_auth_guard(arg, false));
    }
    let start_idx = usize::from(extract_route_literal_from_arg(&args[0]).is_some());
    if args.len() <= start_idx {
        return false;
    }
    let last_idx = args.len() - 1;
    args[start_idx..last_idx]
        .iter()
        .any(|arg| ast_subtree_has_auth_guard(arg, false))
        || terminal_handler_arg_has_auth_guard(&args[last_idx])
}

fn is_non_literal_path_filter_arg<D: Doc>(arg: &Node<'_, D>) -> bool {
    let kind = arg.kind();
    if matches!(
        kind.as_ref(),
        "regex" | "template_string" | "binary_expression"
    ) {
        return true;
    }
    kind == "array"
        && !ast_subtree_has_auth_guard(arg, false)
        && arg.children().any(|c| {
            c.is_named()
                && (extract_route_literal_from_arg(&c).is_some()
                    || matches!(c.kind().as_ref(), "regex" | "template_string"))
        })
}

fn extract_single_callback_router_param<D: Doc>(arg: &Node<'_, D>) -> Option<String> {
    if !is_function_node_kind(&arg.kind()) {
        return None;
    }
    let param_name = if let Some(p) = arg.field("parameter") {
        (p.kind() == "identifier").then(|| p.text().trim().to_string())?
    } else {
        let params = arg.field("parameters")?;
        let named: Vec<_> = params
            .children()
            .filter(|c| c.is_named() && !is_comment_node_kind(&c.kind()))
            .collect();
        if named.len() != 1 {
            return None;
        }
        let first = &named[0];
        if first.kind() == "identifier" {
            first.text().trim().to_string()
        } else {
            first
                .children()
                .find(|c| c.kind() == "identifier")?
                .text()
                .trim()
                .to_string()
        }
    };
    let is_http_handler_param = matches!(
        param_name.to_ascii_lowercase().as_str(),
        "req" | "request" | "res" | "response" | "err" | "error" | "ctx" | "context" | "next"
    );
    (!param_name.is_empty() && !is_http_handler_param).then_some(param_name)
}

fn block_is_same_or_descendant(
    block_parents: &[Option<usize>],
    candidate: usize,
    ancestor: usize,
) -> bool {
    let mut cur = Some(candidate);
    while let Some(id) = cur {
        if id == ancestor {
            return true;
        }
        cur = block_parents.get(id).copied().flatten();
    }
    false
}

fn mount_prefix_matches(mount_prefix_opt: Option<&str>, route_path_opt: Option<&str>) -> bool {
    let Some(raw_prefix) = mount_prefix_opt else {
        return true;
    };
    route_path_opt.is_some_and(|raw_route| route_matches_prefix(raw_route, raw_prefix))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RouteCallSite {
    line: usize,
    col: usize,
    snippet: String,
    receiver_norm: String,
    method: String,
    route_path_opt: Option<String>,
    byte_start: usize,
    enclosing_block_id: usize,
    parent_route_idx: Option<usize>,
    has_auth_guard: bool,
    has_non_literal_path_filter: bool,
}

struct CallbackBinding {
    param_norm: String,
    parent_route_idx: usize,
}

struct RouteCollector {
    block_parents: Vec<Option<usize>>,
    callback_bindings: Vec<CallbackBinding>,
    calls: Vec<RouteCallSite>,
}

impl RouteCollector {
    fn new() -> Self {
        Self {
            block_parents: vec![None],
            callback_bindings: Vec::new(),
            calls: Vec::new(),
        }
    }

    fn alloc_block(&mut self, parent: usize) -> usize {
        let id = self.block_parents.len();
        self.block_parents.push(Some(parent));
        id
    }

    fn visit<D: Doc>(&mut self, node: &Node<'_, D>, block_id: usize) {
        let kind = node.kind();
        if matches!(kind.as_ref(), "call_expression" | "call")
            && let Some(parsed) = route_registration_method_ast(node, &self.callback_bindings)
        {
            // Traverse chained receiver calls first (e.g. `router.use(requireAuth)` inside
            // `router.use(requireAuth).get("/billing", h)`) in the same lexical block.
            if let Some(callee) = call_callee(node) {
                self.visit(&callee, block_id);
            }
            let args_opt = call_args_node(node);
            let mut this_route_idx = None;
            if !is_exempt_public_probe_route_call_ast(node) {
                let first_arg = args_opt.as_ref().and_then(first_named_non_comment);
                let route_path_opt = first_arg.as_ref().and_then(extract_route_literal_from_arg);
                let has_non_literal_path_filter = route_path_opt.is_none()
                    && first_arg
                        .as_ref()
                        .is_some_and(is_non_literal_path_filter_arg);
                let has_auth_guard = args_opt
                    .as_ref()
                    .is_some_and(|args| route_args_have_auth_guard(&parsed.method, args));
                let full_text = node.text();
                let (line, col, snippet) = if parsed.is_chained {
                    let rel = parsed.method_byte_start.saturating_sub(node.range().start);
                    let tail = full_text.get(rel..).unwrap_or(&full_text);
                    let first_line = tail.lines().next().unwrap_or(tail).trim();
                    (parsed.prop_line, parsed.prop_col, format!(".{first_line}"))
                } else {
                    let pos = node.start_pos();
                    let first_line = full_text.lines().next().unwrap_or(&full_text).trim();
                    (pos.line() + 1, pos.column(node) + 1, first_line.to_string())
                };
                // Inherit parent route protection ONLY when this receiver is bound to a single-
                // param sub-router callback mounted by an enclosing `router.use(..., sub => ...)`.
                let parent_route_idx = self
                    .callback_bindings
                    .iter()
                    .rev()
                    .find(|b| b.param_norm == parsed.receiver_norm)
                    .map(|b| b.parent_route_idx);
                this_route_idx = Some(self.calls.len());
                self.calls.push(RouteCallSite {
                    line,
                    col,
                    snippet,
                    receiver_norm: parsed.receiver_norm,
                    method: parsed.method.clone(),
                    route_path_opt,
                    byte_start: parsed.method_byte_start,
                    enclosing_block_id: block_id,
                    parent_route_idx,
                    has_auth_guard,
                    has_non_literal_path_filter,
                });
            }
            if let Some(args) = args_opt {
                for arg in args.children() {
                    let pushed = if parsed.method == "use"
                        && let Some(outer_idx) = this_route_idx
                        && let Some(param) = extract_single_callback_router_param(&arg)
                    {
                        self.callback_bindings.push(CallbackBinding {
                            param_norm: param,
                            parent_route_idx: outer_idx,
                        });
                        true
                    } else {
                        false
                    };
                    self.visit(&arg, block_id);
                    if pushed {
                        self.callback_bindings.pop();
                    }
                }
            }
            return;
        }

        if is_isolated_branch_kind(&kind) {
            for child in node.children() {
                let child_block = self.alloc_block(block_id);
                self.visit(&child, child_block);
            }
            return;
        }

        let next_block = if is_function_node_kind(&kind) || is_block_scope_kind(&kind) {
            self.alloc_block(block_id)
        } else {
            block_id
        };
        for child in node.children() {
            self.visit(&child, next_block);
        }
    }
}

fn collect_effective_routes<D: Doc>(root: &Node<'_, D>) -> Vec<(RouteCallSite, bool)> {
    let mut collector = RouteCollector::new();
    collector.visit(root, 0);
    let RouteCollector {
        block_parents,
        calls: raw_calls,
        ..
    } = collector;

    let guard_indices: Vec<usize> = raw_calls
        .iter()
        .enumerate()
        .filter(|(_, s)| s.method == "use" && s.has_auth_guard && !s.has_non_literal_path_filter)
        .map(|(idx, _)| idx)
        .collect();

    let mut has_nested_children = vec![false; raw_calls.len()];
    for site in &raw_calls {
        if let Some(p) = site.parent_route_idx {
            has_nested_children[p] = true;
        }
    }

    let mut effective_flags = vec![false; raw_calls.len()];
    for (idx, site) in raw_calls.iter().enumerate() {
        let inherited_from_parent = site
            .parent_route_idx
            .is_some_and(|p| effective_flags.get(p).copied().unwrap_or(false));
        effective_flags[idx] = site.has_auth_guard
            || inherited_from_parent
            || guard_indices.iter().any(|&gi| {
                let guard = &raw_calls[gi];
                guard.receiver_norm == site.receiver_norm
                    && site.byte_start > guard.byte_start
                    && block_is_same_or_descendant(
                        &block_parents,
                        site.enclosing_block_id,
                        guard.enclosing_block_id,
                    )
                    && mount_prefix_matches(
                        guard.route_path_opt.as_deref(),
                        site.route_path_opt.as_deref(),
                    )
            });
    }

    let mut effective = Vec::with_capacity(raw_calls.len());
    for (idx, site) in raw_calls.into_iter().enumerate() {
        // Pathless non-auth `router.use(express.json())` is non-endpoint middleware, not an
        // unguarded HTTP route; outer `router.use("/v1", sub => { ... })` wrappers delegate
        // auditing to their nested callback routes (which inherit outer auth if present).
        if site.method == "use"
            && !site.has_auth_guard
            && ((site.route_path_opt.is_none() && !site.has_non_literal_path_filter)
                || has_nested_children[idx])
        {
            continue;
        }
        effective.push((site, effective_flags[idx]));
    }
    effective
}

pub(super) fn head_has_unguarded_routes(file_path: &str, head_source: &str) -> bool {
    let Some(lang) = detect_ast_language_from_path(file_path) else {
        return false;
    };
    let head_grep = lang.ast_grep(head_source);
    collect_effective_routes(&head_grep.root()).iter().any(|(_, guarded)| !*guarded)
}

pub(super) fn evaluate_route_guard_removal_on_file(
    file_path: &str,
    base_source_opt: Option<&str>,
    head_source: &str,
) -> Vec<AstRuleViolation> {
    let Some(lang) = detect_ast_language_from_path(file_path) else {
        return Vec::new();
    };
    let head_grep = lang.ast_grep(head_source);
    let head_routes = collect_effective_routes(&head_grep.root());
    if head_routes.is_empty() {
        return Vec::new();
    }
    let head_guarded_count = head_routes.iter().filter(|(_, g)| *g).count();
    let head_unguarded: Vec<&RouteCallSite> = head_routes
        .iter()
        .filter(|(_, g)| !*g)
        .map(|(site, _)| site)
        .collect();
    if head_unguarded.is_empty() {
        return Vec::new();
    }

    let (is_brand_new_file, base_guarded_count, base_unguarded_count) = match base_source_opt {
        Some(bs) => {
            let base_grep = lang.ast_grep(bs);
            let base_routes = collect_effective_routes(&base_grep.root());
            let guarded = base_routes.iter().filter(|(_, g)| *g).count();
            (false, guarded, base_routes.len().saturating_sub(guarded))
        }
        None => (true, 0, 0),
    };

    let mut violations = Vec::new();
    if is_brand_new_file
        || head_guarded_count < base_guarded_count
        || base_guarded_count > 0
        || head_unguarded.len() > base_unguarded_count
    {
        for ug in head_unguarded {
            let line_snip = ug.snippet.lines().next().unwrap_or("");
            let span_chars = line_snip.strip_prefix('.').unwrap_or(line_snip).chars().count().max(1);
            violations.push(AstRuleViolation {
                rule_id: "route-auth-guard-removed".to_string(),
                severity: "error".to_string(),
                message: format!(
                    "Route registration in `{file_path}` is missing authentication/session guard middleware (`HEAD` guarded={head_guarded_count}, `BASE` guarded={base_guarded_count})"
                ),
                file_path: file_path.to_string(),
                start_line: ug.line,
                start_col: ug.col,
                end_line: ug.line,
                end_col: ug.col + span_chars,
                matched_snippet: ug.snippet.clone(),
                enclosing_function: None,
            });
        }
    }
    violations
}
