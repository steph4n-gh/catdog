use std::collections::BTreeSet;
use tree_sitter::{Language, Node, Parser};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceLang {
    Go,
    Rust,
    Python,
    TypeScript,
    C,
    Cpp,
    Java,
}

impl SourceLang {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::TypeScript => "typescript",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Java => "java",
        }
    }

    pub fn from_ext(ext: &str) -> Option<Self> {
        match ext {
            "go" => Some(Self::Go),
            "rs" => Some(Self::Rust),
            "py" => Some(Self::Python),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Self::TypeScript),
            "c" | "h" => Some(Self::C),
            "cc" | "cpp" | "cxx" | "hpp" | "hh" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            _ => None,
        }
    }

    pub fn from_flag(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "go" => Some(Self::Go),
            "rs" | "rust" => Some(Self::Rust),
            "py" | "python" => Some(Self::Python),
            "ts" | "tsx" | "typescript" | "js" | "mjs" | "cjs" | "javascript" => Some(Self::TypeScript),
            "c" => Some(Self::C),
            "cpp" | "c++" | "cc" | "cxx" => Some(Self::Cpp),
            "java" => Some(Self::Java),
            _ => None,
        }
    }

    fn ts_language_for_path(self, rel_path: &str) -> Option<Language> {
        match self {
            Self::Go => Some(tree_sitter_go::LANGUAGE.into()),
            Self::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            Self::TypeScript => {
                let lower = rel_path.to_ascii_lowercase();
                if lower.ends_with(".tsx") || lower.ends_with(".jsx") {
                    Some(tree_sitter_typescript::LANGUAGE_TSX.into())
                } else {
                    Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
                }
            }
            Self::C => Some(tree_sitter_c::LANGUAGE.into()),
            Self::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
            Self::Java => Some(tree_sitter_java::LANGUAGE.into()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct IfBranch {
    pub line: usize,
    pub condition: String,
    pub body: String,
    pub has_else: bool,
    pub is_else_if: bool,
    pub has_return_or_err: bool,
    pub in_loop: bool,
}

#[derive(Debug, Clone)]
pub struct LoopInfo {
    pub line: usize,
    pub end_line: usize,
    pub body: String,
    pub has_continue: bool,
    pub assigned_vars: BTreeSet<String>,
    pub cleared_before_continue: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct TypeAssertInfo {
    pub line: usize,
    pub expr: String,
    pub target_var: String,
    pub asserted_type: String,
}

#[derive(Debug, Clone)]
pub struct CallSite {
    pub line: usize,
    pub end_line: usize,
    pub callee: String,
    pub receiver: Option<String>,
    pub args: String,
}

#[derive(Debug, Clone)]
pub struct FunctionIR {
    pub file: String,
    pub language: SourceLang,
    pub receiver: Option<String>,
    pub name: String,
    pub full_symbol: String,
    pub start_line: usize,
    pub body_start_line: usize,
    pub end_line: usize,
    pub params: Vec<String>,
    pub param_sig: String,
    pub imports: Vec<String>,
    pub discarded_vars: Vec<(usize, String)>,
    pub guard_idents: BTreeSet<String>,
    pub calls: BTreeSet<String>,
    pub qualified_calls: BTreeSet<String>,
    pub call_sites: Vec<CallSite>,
    pub if_branches: Vec<IfBranch>,
    pub loops: Vec<LoopInfo>,
    pub type_assertions: Vec<TypeAssertInfo>,
    pub body_text: String,
}

fn node_text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

pub fn parse_file(rel_path: &str, lang: SourceLang, source: &str) -> Vec<FunctionIR> {
    parse_file_filtered(rel_path, lang, source, false)
}

pub fn parse_file_filtered(
    rel_path: &str,
    lang: SourceLang,
    source: &str,
    skip_embedded_tests: bool,
) -> Vec<FunctionIR> {
    let Some(ts_lang) = lang.ts_language_for_path(rel_path) else {
        return Vec::new();
    };
    let mut parser = Parser::new();
    if parser.set_language(&ts_lang).is_err() {
        return Vec::new();
    }
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };
    let src_bytes = source.as_bytes();
    let file_imports = extract_file_imports(tree.root_node(), lang, src_bytes);
    let mut funcs = Vec::new();
    collect_functions(
        tree.root_node(),
        rel_path,
        lang,
        src_bytes,
        None,
        skip_embedded_tests,
        &mut funcs,
    );
    for f in &mut funcs {
        f.imports = file_imports.clone();
    }
    funcs
}

fn unquote_import_token(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | '<' | '>'))
        .trim()
        .to_string()
}

fn strip_rust_use_alias(s: &str) -> String {
    let before_as = s.split(" as ").next().unwrap_or(s).trim();
    before_as
        .trim_end_matches("::*")
        .trim_end_matches("::self")
        .trim()
        .to_string()
}

fn expand_rust_use_part(prefix: &str, part: &str, out: &mut BTreeSet<String>, depth: usize) {
    let p = part.trim();
    if p.is_empty() {
        return;
    }
    if p == "self" || p.starts_with("self ") {
        if !prefix.is_empty() {
            out.insert(prefix.to_string());
        }
        return;
    }
    let combined = if prefix.is_empty() {
        p.to_string()
    } else {
        format!("{prefix}::{p}")
    };
    expand_rust_use(&combined, out, depth);
}

fn expand_rust_use(raw: &str, out: &mut BTreeSet<String>, depth: usize) {
    if depth > 6 {
        return;
    }
    let s = raw.trim().trim_end_matches(';').trim();
    if s.is_empty() {
        return;
    }
    if let Some(open) = s.find('{') {
        if let Some(close) = s.rfind('}') {
            if close > open {
                let prefix = s[..open].trim().trim_end_matches("::").trim();
                if !prefix.is_empty() {
                    out.insert(prefix.to_string());
                }
                let inner = &s[open + 1..close];
                let mut brace_depth = 0usize;
                let mut start = 0usize;
                for (i, ch) in inner.char_indices() {
                    match ch {
                        '{' => brace_depth += 1,
                        '}' => brace_depth = brace_depth.saturating_sub(1),
                        ',' if brace_depth == 0 => {
                            let part = inner[start..i].trim();
                            expand_rust_use_part(prefix, part, out, depth + 1);
                            start = i + 1;
                        }
                        _ => {}
                    }
                }
                if start < inner.len() {
                    let part = inner[start..].trim();
                    expand_rust_use_part(prefix, part, out, depth + 1);
                }
                return;
            }
        }
    }
    let clean = strip_rust_use_alias(s);
    if !clean.is_empty() {
        out.insert(clean);
    }
}

fn extract_file_imports(root: Node, lang: SourceLang, src: &[u8]) -> Vec<String> {
    let mut imports = BTreeSet::new();
    let mut stack = vec![root];

    while let Some(node) = stack.pop() {
        let kind = node.kind();
        // Skip function/method bodies to keep import extraction file-level and fast
        if matches!(
            kind,
            "function_declaration"
                | "method_declaration"
                | "function_item"
                | "function_definition"
                | "method_definition"
                | "constructor_declaration"
                | "arrow_function"
                | "function_expression"
        ) {
            continue;
        }

        match lang {
            SourceLang::Go => {
                if kind == "import_spec" {
                    if let Some(path_n) = node.child_by_field_name("path") {
                        let clean = unquote_import_token(node_text(path_n, src));
                        if !clean.is_empty() {
                            imports.insert(clean);
                        }
                    }
                    continue;
                }
            }
            SourceLang::Rust => {
                if kind == "use_declaration" {
                    let txt = node_text(node, src).trim();
                    let body = if let Some(rest) = txt.strip_prefix("use ") {
                        rest
                    } else if let Some(pos) = txt.find(" use ") {
                        &txt[pos + 5..]
                    } else {
                        txt
                    };
                    expand_rust_use(body, &mut imports, 0);
                    continue;
                }
                if kind == "mod_item" && node.child_by_field_name("body").is_none() {
                    if let Some(name_n) = node.child_by_field_name("name") {
                        let mname = node_text(name_n, src).trim();
                        if !mname.is_empty() && mname != "tests" && mname != "test" {
                            imports.insert(mname.to_string());
                        }
                    }
                    continue;
                }
            }
            SourceLang::Python => {
                if kind == "import_statement" {
                    let txt = node_text(node, src).replace('\n', " ");
                    let rest = txt.trim().strip_prefix("import ").unwrap_or(txt.trim());
                    for part in rest.split(',') {
                        let mod_name = part.split(" as ").next().unwrap_or(part).trim();
                        if !mod_name.is_empty() {
                            imports.insert(mod_name.to_string());
                        }
                    }
                    continue;
                }
                if kind == "import_from_statement" {
                    let flat = node_text(node, src)
                        .replace(['\n', '\r', '(', ')', '\\'], " ");
                    let trimmed = flat.trim();
                    if let Some(after_from) = trimmed.strip_prefix("from ") {
                        if let Some((mod_raw, items_raw)) = after_from.split_once(" import ") {
                            let mod_clean: String = mod_raw.split_whitespace().collect();
                            let has_non_dot = mod_clean.chars().any(|c| c != '.');
                            if has_non_dot {
                                imports.insert(mod_clean.clone());
                            }
                            for item in items_raw.split(',') {
                                let sym = item.split(" as ").next().unwrap_or(item).trim();
                                if sym.is_empty() || sym == "*" {
                                    continue;
                                }
                                if mod_clean.is_empty() {
                                    imports.insert(sym.to_string());
                                } else if mod_clean.ends_with('.') {
                                    imports.insert(format!("{mod_clean}{sym}"));
                                } else {
                                    imports.insert(format!("{mod_clean}.{sym}"));
                                }
                            }
                        }
                    }
                    continue;
                }
            }
            SourceLang::TypeScript => {
                if kind == "import_statement" || kind == "export_statement" {
                    if let Some(src_n) = node.child_by_field_name("source") {
                        let clean = unquote_import_token(node_text(src_n, src));
                        if !clean.is_empty() {
                            imports.insert(clean);
                        }
                    }
                    continue;
                }
                if kind == "call_expression" {
                    if let (Some(fn_n), Some(args_n)) = (
                        node.child_by_field_name("function"),
                        node.child_by_field_name("arguments"),
                    ) {
                        if node_text(fn_n, src).trim() == "require" {
                            if let Some(arg0) = args_n.named_child(0) {
                                let clean = unquote_import_token(node_text(arg0, src));
                                if !clean.is_empty() {
                                    imports.insert(clean);
                                }
                            }
                        }
                    }
                }
            }
            SourceLang::Java => {
                if kind == "import_declaration" {
                    let txt = node_text(node, src).trim();
                    let after_import = txt.strip_prefix("import").unwrap_or(txt).trim();
                    let rest = after_import
                        .strip_prefix("static ")
                        .unwrap_or(after_import)
                        .trim()
                        .trim_end_matches(';')
                        .trim();
                    if !rest.is_empty() {
                        imports.insert(rest.to_string());
                    }
                    continue;
                }
            }
            SourceLang::C | SourceLang::Cpp => {
                if kind == "preproc_include" {
                    if let Some(path_n) = node.child_by_field_name("path") {
                        let clean = unquote_import_token(node_text(path_n, src));
                        if !clean.is_empty() {
                            imports.insert(clean);
                        }
                    }
                    continue;
                }
            }
        }

        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }

    imports.into_iter().collect()
}

fn has_rust_test_attr(node: Node, src: &[u8]) -> bool {
    let mut prev = node.prev_sibling();
    while let Some(p) = prev {
        match p.kind() {
            "attribute_item" => {
                let compact: String = node_text(p, src)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let lower = compact.to_ascii_lowercase();
                if lower.contains("cfg(test)")
                    || lower == "#[test]"
                    || lower.contains("::test]")
                    || lower.contains("::test(")
                    || lower.contains("rstest")
                {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        prev = p.prev_sibling();
    }
    false
}

fn collect_functions(
    root: Node,
    rel_path: &str,
    lang: SourceLang,
    src: &[u8],
    enclosing_type: Option<&str>,
    skip_embedded_tests: bool,
    out: &mut Vec<FunctionIR>,
) {
    // Iterative DFS stack so deeply nested generated/minified ASTs can never overflow the thread stack.
    let mut stack: Vec<(Node, Option<String>)> = vec![(root, enclosing_type.map(str::to_string))];
    while let Some((node, enc)) = stack.pop() {
        let kind = node.kind();
        match lang {
            SourceLang::Go => {
                if kind == "function_declaration" || kind == "method_declaration" {
                    if let Some(ir) = extract_go_func(node, rel_path, src) {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::Rust => {
                if skip_embedded_tests && kind == "mod_item" {
                    let mod_name = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src))
                        .unwrap_or("");
                    if has_rust_test_attr(node, src) || mod_name == "tests" || mod_name == "test" {
                        continue;
                    }
                }
                if kind == "impl_item" {
                    if skip_embedded_tests && has_rust_test_attr(node, src) {
                        continue;
                    }
                    let ty = node
                        .child_by_field_name("type")
                        .map(|n| clean_type_name(node_text(n, src)));
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        stack.push((child, ty.clone()));
                    }
                    continue;
                }
                if kind == "function_item" {
                    if skip_embedded_tests && has_rust_test_attr(node, src) {
                        continue;
                    }
                    if let Some(ir) = extract_rust_func(node, rel_path, src, enc.as_deref()) {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::Python => {
                if kind == "class_definition" {
                    let cls = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string());
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        stack.push((child, cls.clone()));
                    }
                    continue;
                }
                if kind == "function_definition" {
                    if let Some(ir) = extract_python_func(node, rel_path, src, enc.as_deref()) {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::TypeScript => {
                if kind == "class_declaration" {
                    let cls = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).to_string());
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        stack.push((child, cls.clone()));
                    }
                    continue;
                }
                if kind == "variable_declarator" {
                    if let (Some(name_n), Some(val_n)) = (
                        node.child_by_field_name("name"),
                        node.child_by_field_name("value"),
                    ) {
                        let name = node_text(name_n, src).trim().to_string();
                        if !name.is_empty()
                            && name.chars().all(|c| c.is_alphanumeric() || c == '_')
                        {
                            if let Some((fn_node, is_factory)) =
                                unwrap_ts_function_node(val_n, src)
                            {
                                if is_factory {
                                    // Effect.gen(...) service constructors (e.g. `const make = Effect.gen(...)`)
                                    // contain sibling methods as inner `const foo = Effect.fn(...)` bindings;
                                    // descend so each method is extracted cleanly as its own FunctionIR.
                                    let mut cursor = node.walk();
                                    let children: Vec<Node> = node.children(&mut cursor).collect();
                                    for child in children.into_iter().rev() {
                                        stack.push((child, enc.clone()));
                                    }
                                    continue;
                                }
                                if let Some(body) = fn_node.child_by_field_name("body") {
                                    if body.kind() == "statement_block" {
                                        let param_sig = fn_node
                                            .child_by_field_name("parameters")
                                            .map(|n| node_text(n, src).to_string())
                                            .unwrap_or_default();
                                        let params = extract_ident_names_from_params(&param_sig);
                                        out.push(build_ir(
                                            rel_path,
                                            SourceLang::TypeScript,
                                            enc.clone(),
                                            name,
                                            node,
                                            body,
                                            params,
                                            param_sig,
                                            src,
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                if kind == "pair" {
                    if let (Some(key_n), Some(val_n)) = (
                        node.child_by_field_name("key"),
                        node.child_by_field_name("value"),
                    ) {
                        let key = node_text(key_n, src)
                            .trim()
                            .trim_matches(|c| c == '"' || c == '\'')
                            .to_string();
                        if !key.is_empty()
                            && key.chars().all(|c| c.is_alphanumeric() || c == '_')
                            && val_n.kind() == "call_expression"
                        {
                            if let Some((fn_node, is_factory)) =
                                unwrap_ts_function_node(val_n, src)
                            {
                                if !is_factory {
                                    if let Some(body) = fn_node.child_by_field_name("body") {
                                        if body.kind() == "statement_block" {
                                            let param_sig = fn_node
                                                .child_by_field_name("parameters")
                                                .map(|n| node_text(n, src).to_string())
                                                .unwrap_or_default();
                                            let params = extract_ident_names_from_params(&param_sig);
                                            out.push(build_ir(
                                                rel_path,
                                                SourceLang::TypeScript,
                                                enc.clone(),
                                                key,
                                                node,
                                                body,
                                                params,
                                                param_sig,
                                                src,
                                            ));
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if kind == "call_expression" {
                    if let Some((route_name, fn_node)) = extract_ts_route_handler(node, src) {
                        if let Some(body) = fn_node.child_by_field_name("body") {
                            if body.kind() == "statement_block" {
                                let param_sig = fn_node
                                    .child_by_field_name("parameters")
                                    .map(|n| node_text(n, src).to_string())
                                    .unwrap_or_default();
                                let params = extract_ident_names_from_params(&param_sig);
                                out.push(build_ir(
                                    rel_path,
                                    SourceLang::TypeScript,
                                    enc.clone(),
                                    route_name,
                                    node,
                                    body,
                                    params,
                                    param_sig,
                                    src,
                                ));
                                // Still descend into the receiver of `.handle(...)` chains!
                                if let Some(func_n) = node.child_by_field_name("function") {
                                    if let Some(obj_n) = func_n.child_by_field_name("object") {
                                        stack.push((obj_n, enc.clone()));
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
                if kind == "assignment_expression" {
                    // CommonJS `module.exports = function(...) { ... }` and `exports.foo = function(...) { ... }`
                    if let (Some(left_n), Some(right_n)) = (
                        node.child_by_field_name("left"),
                        node.child_by_field_name("right"),
                    ) {
                        let lhs_txt = node_text(left_n, src).trim();
                        let cjs_name = if lhs_txt == "module.exports" {
                            rel_path
                                .rsplit('/')
                                .next()
                                .unwrap_or(rel_path)
                                .split('.')
                                .next()
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                        } else if let Some(prop) = lhs_txt
                            .strip_prefix("module.exports.")
                            .or_else(|| lhs_txt.strip_prefix("exports."))
                        {
                            if !prop.is_empty() && prop.chars().all(|c| c.is_alphanumeric() || c == '_') {
                                Some(prop.to_string())
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(name) = cjs_name {
                            if let Some((fn_node, is_factory)) = unwrap_ts_function_node(right_n, src) {
                                if !is_factory {
                                    if let Some(body) = fn_node.child_by_field_name("body") {
                                        if body.kind() == "statement_block" {
                                            let param_sig = fn_node
                                                .child_by_field_name("parameters")
                                                .map(|n| node_text(n, src).to_string())
                                                .unwrap_or_default();
                                            let params = extract_ident_names_from_params(&param_sig);
                                            out.push(build_ir(
                                                rel_path,
                                                SourceLang::TypeScript,
                                                enc.clone(),
                                                name,
                                                node,
                                                body,
                                                params,
                                                param_sig,
                                                src,
                                            ));
                                            continue;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if kind == "function_declaration" || kind == "method_definition" {
                    if let Some(ir) = extract_ts_func(node, rel_path, src, enc.as_deref()) {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::C => {
                if kind == "function_definition" {
                    if let Some(ir) =
                        extract_c_cpp_func(node, rel_path, SourceLang::C, src, enc.as_deref())
                    {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::Cpp => {
                if matches!(kind, "class_specifier" | "struct_specifier" | "namespace_definition") {
                    let next_enc = node
                        .child_by_field_name("name")
                        .map(|n| clean_type_name(node_text(n, src)))
                        .filter(|s| !s.is_empty())
                        .or_else(|| enc.clone());
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        stack.push((child, next_enc.clone()));
                    }
                    continue;
                }
                if kind == "function_definition" {
                    if let Some(ir) =
                        extract_c_cpp_func(node, rel_path, SourceLang::Cpp, src, enc.as_deref())
                    {
                        out.push(ir);
                    }
                    continue;
                }
            }
            SourceLang::Java => {
                if matches!(
                    kind,
                    "class_declaration"
                        | "interface_declaration"
                        | "enum_declaration"
                        | "record_declaration"
                ) {
                    let next_enc = node
                        .child_by_field_name("name")
                        .map(|n| node_text(n, src).trim().to_string())
                        .filter(|s| !s.is_empty())
                        .or_else(|| enc.clone());
                    let mut cursor = node.walk();
                    let children: Vec<Node> = node.children(&mut cursor).collect();
                    for child in children.into_iter().rev() {
                        stack.push((child, next_enc.clone()));
                    }
                    continue;
                }
                if matches!(kind, "method_declaration" | "constructor_declaration") {
                    if let Some(ir) = extract_java_func(node, rel_path, src, enc.as_deref()) {
                        out.push(ir);
                    }
                    continue;
                }
            }
        }

        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push((child, enc.clone()));
        }
    }
}

fn clean_type_name(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('*')
        .split('<')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_string()
}

fn extract_go_func(node: Node, rel_path: &str, src: &[u8]) -> Option<FunctionIR> {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src))?.to_string();
    let receiver = node.child_by_field_name("receiver").and_then(|r| {
        let txt = node_text(r, src);
        // Extract type token from `(p *Azure)` -> `Azure`
        txt.trim_matches(|c| c == '(' || c == ')')
            .split_whitespace()
            .last()
            .map(clean_type_name)
    });
    let param_sig = node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_ident_names_from_params(&param_sig);
    let body = node.child_by_field_name("body")?;
    Some(build_ir(
        rel_path,
        SourceLang::Go,
        receiver,
        name,
        node,
        body,
        params,
        param_sig,
        src,
    ))
}

fn extract_rust_func(
    node: Node,
    rel_path: &str,
    src: &[u8],
    enclosing_type: Option<&str>,
) -> Option<FunctionIR> {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src))?.to_string();
    let param_sig = node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_ident_names_from_params(&param_sig);
    let body = node.child_by_field_name("body")?;
    Some(build_ir(
        rel_path,
        SourceLang::Rust,
        enclosing_type.map(|s| s.to_string()),
        name,
        node,
        body,
        params,
        param_sig,
        src,
    ))
}

fn extract_python_func(
    node: Node,
    rel_path: &str,
    src: &[u8],
    enclosing_type: Option<&str>,
) -> Option<FunctionIR> {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src))?.to_string();
    let param_sig = node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_ident_names_from_params(&param_sig);
    let body = node.child_by_field_name("body")?;
    Some(build_ir(
        rel_path,
        SourceLang::Python,
        enclosing_type.map(|s| s.to_string()),
        name,
        node,
        body,
        params,
        param_sig,
        src,
    ))
}

fn is_ts_fn_expr_kind(kind: &str) -> bool {
    matches!(kind, "arrow_function" | "function_expression" | "generator_function")
}

/// Unwraps TypeScript/Effect-TS function wrappers like `Effect.fn("...")(function* (...) { ... })`,
/// `Effect.fnUntraced(function* (...) { ... })`, `Effect.gen(function* () { ... })`, and `.pipe(...)`.
/// Returns `(fn_node, is_factory)` where `is_factory == true` for `Effect.gen(...)` constructors
/// whose inner `const method = Effect.fn(...)` bindings should be extracted individually.
fn unwrap_ts_function_node<'a>(mut node: Node<'a>, src: &[u8]) -> Option<(Node<'a>, bool)> {
    for _ in 0..8 {
        let kind = node.kind();
        if is_ts_fn_expr_kind(kind) {
            return Some((node, false));
        }
        if kind == "parenthesized_expression" || kind == "as_expression" || kind == "satisfies_expression" {
            let inner = node.named_child(0)?;
            node = inner;
            continue;
        }
        if kind != "call_expression" {
            return None;
        }
        let func_n = node.child_by_field_name("function")?;
        let args_n = node.child_by_field_name("arguments")?;
        // Unwrap `expr.pipe(...)`
        if func_n.kind() == "member_expression" {
            if let Some(prop) = func_n.child_by_field_name("property") {
                if node_text(prop, src).trim() == "pipe" {
                    if let Some(obj) = func_n.child_by_field_name("object") {
                        node = obj;
                        continue;
                    }
                }
            }
        }
        let fn_txt = node_text(func_n, src).trim();
        let is_effect_gen = fn_txt == "Effect.gen" || fn_txt.ends_with(".gen");
        let is_effect_fn = fn_txt == "Effect.fn"
            || fn_txt == "Effect.fnUntraced"
            || fn_txt.starts_with("Effect.fn(")
            || fn_txt.starts_with("Effect.fn<");
        if is_effect_gen || is_effect_fn {
            let mut cursor = args_n.walk();
            for arg in args_n.named_children(&mut cursor) {
                if is_ts_fn_expr_kind(arg.kind()) {
                    return Some((arg, is_effect_gen));
                }
            }
        }
        return None;
    }
    None
}

/// Extracts Effect `HttpApiBuilder` / router handlers of the form
/// `handlers.handle("routeName", Effect.fn(...)(function* (...) { ... }))` or `.handleRaw(...)`.
fn extract_ts_route_handler<'a>(node: Node<'a>, src: &[u8]) -> Option<(String, Node<'a>)> {
    let func_n = node.child_by_field_name("function")?;
    if func_n.kind() != "member_expression" {
        return None;
    }
    let prop = func_n.child_by_field_name("property")?;
    let prop_name = node_text(prop, src).trim();
    if prop_name != "handle" && prop_name != "handleRaw" {
        return None;
    }
    let args_n = node.child_by_field_name("arguments")?;
    let mut cursor = args_n.walk();
    let args: Vec<Node<'a>> = args_n.named_children(&mut cursor).collect();
    if args.len() < 2 {
        return None;
    }
    let raw_route = node_text(args[0], src)
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    if raw_route.is_empty()
        || raw_route.len() > 64
        || !raw_route
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return None;
    }
    let (fn_node, is_factory) = unwrap_ts_function_node(args[1], src)?;
    if is_factory {
        return None;
    }
    Some((raw_route.to_string(), fn_node))
}

fn extract_ts_func(
    node: Node,
    rel_path: &str,
    src: &[u8],
    enclosing_type: Option<&str>,
) -> Option<FunctionIR> {
    let name = node.child_by_field_name("name").map(|n| node_text(n, src))?.to_string();
    let param_sig = node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_ident_names_from_params(&param_sig);
    let body = node.child_by_field_name("body")?;
    Some(build_ir(
        rel_path,
        SourceLang::TypeScript,
        enclosing_type.map(|s| s.to_string()),
        name,
        node,
        body,
        params,
        param_sig,
        src,
    ))
}

fn extract_ident_names_from_params(sig: &str) -> Vec<String> {
    let inner = sig.trim().trim_start_matches('(').trim_end_matches(')');
    let mut out = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        // Take first identifier token before ':' or whitespace
        let tok = p
            .split(|c: char| c == ':' || c == '=' || c.is_whitespace())
            .find(|t| !t.is_empty() && *t != "mut" && *t != "&" && *t != "self" && *t != "&self")
            .unwrap_or("");
        let clean = tok.trim_start_matches(|c: char| c == '*' || c == '&' || c == '.');
        if !clean.is_empty() && clean.chars().all(|c| c.is_alphanumeric() || c == '_') {
            out.push(clean.to_string());
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_ir(
    rel_path: &str,
    lang: SourceLang,
    receiver: Option<String>,
    name: String,
    func_node: Node,
    body_node: Node,
    params: Vec<String>,
    param_sig: String,
    src: &[u8],
) -> FunctionIR {
    let full_symbol = match &receiver {
        Some(r) => format!("{r}.{name}"),
        None => name.clone(),
    };
    let start_line = func_node.start_position().row + 1;
    let body_start_line = body_node.start_position().row + 1;
    let end_line = func_node.end_position().row + 1;
    let body_text = node_text(body_node, src).to_string();

    let mut discarded_vars = Vec::new();
    let mut guard_idents = BTreeSet::new();
    let mut calls = BTreeSet::new();
    let mut qualified_calls = BTreeSet::new();
    let mut call_sites = Vec::new();
    let mut if_branches = Vec::new();
    let mut loops = Vec::new();
    let mut type_assertions = Vec::new();

    walk_body(
        body_node,
        lang,
        src,
        &mut discarded_vars,
        &mut guard_idents,
        &mut calls,
        &mut qualified_calls,
        &mut call_sites,
        &mut if_branches,
        &mut loops,
        &mut type_assertions,
    );

    // Recognize Python FastAPI `Depends(get_admin_user)` / `Security(require_admin)` parameter guards.
    if lang == SourceLang::Python && (param_sig.contains("Depends(") || param_sig.contains("Security(")) {
        for needle in ["Depends(", "Security("] {
            let mut rest = param_sig.as_str();
            while let Some(pos) = rest.find(needle) {
                let after = &rest[pos + needle.len()..];
                let ident: String = after
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                if !ident.is_empty() {
                    let il = ident.to_ascii_lowercase();
                    if il.contains("admin")
                        || il.contains("auth")
                        || il.contains("verify")
                        || il.contains("require")
                        || il.contains("permission")
                        || il.contains("role")
                        || il.contains("verified_user")
                        || il.contains("current_user")
                    {
                        guard_idents.insert(ident.clone());
                        calls.insert(ident);
                    }
                }
                rest = after;
            }
        }
    }

    FunctionIR {
        file: rel_path.to_string(),
        language: lang,
        receiver,
        name,
        full_symbol,
        start_line,
        body_start_line,
        end_line,
        params,
        param_sig,
        imports: Vec::new(),
        discarded_vars,
        guard_idents,
        calls,
        qualified_calls,
        call_sites,
        if_branches,
        loops,
        type_assertions,
        body_text,
    }
}

fn split_callee_and_receiver(fn_txt: &str) -> (Option<String>, String) {
    let trimmed = fn_txt.trim();
    let mut best: Option<(usize, usize)> = None; // (sep_start, sep_len)
    for sep in ["::", "->", "?.", "."] {
        if let Some(pos) = trimmed.rfind(sep) {
            let replace = best
                .map(|(bpos, blen)| pos + sep.len() > bpos + blen)
                .unwrap_or(true);
            if replace {
                best = Some((pos, sep.len()));
            }
        }
    }
    if let Some((pos, slen)) = best {
        let recv = trimmed[..pos].trim();
        let callee = trimmed[pos + slen..].trim();
        let recv_opt = if recv.is_empty() {
            None
        } else {
            Some(recv.to_string())
        };
        (recv_opt, callee.to_string())
    } else {
        (None, trimmed.to_string())
    }
}

fn normalize_qualified_call(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .replace("::", ".")
        .replace("->", ".")
        .replace("?.", ".");
    let parts: Vec<&str> = cleaned
        .split('.')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 48 && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .collect();
    if parts.len() >= 2 {
        let start = parts.len().saturating_sub(3);
        let joined = parts[start..].join(".");
        if joined.len() <= 96 {
            return Some(joined);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn walk_body(
    root: Node,
    lang: SourceLang,
    src: &[u8],
    discarded_vars: &mut Vec<(usize, String)>,
    guard_idents: &mut BTreeSet<String>,
    calls: &mut BTreeSet<String>,
    qualified_calls: &mut BTreeSet<String>,
    call_sites: &mut Vec<CallSite>,
    if_branches: &mut Vec<IfBranch>,
    loops: &mut Vec<LoopInfo>,
    type_assertions: &mut Vec<TypeAssertInfo>,
) {
    let mut stack: Vec<Node> = vec![root];
    while let Some(node) = stack.pop() {
    let kind = node.kind();
    let line = node.start_position().row + 1;

    // 1. Collect calls, qualified receiver.method calls, and AST call sites for def-use analysis
    if matches!(kind, "call_expression" | "call") {
        if let Some(func_n) = node.child_by_field_name("function") {
            let fn_txt = node_text(func_n, src).trim();
            let (recv_opt, callee_name) = split_callee_and_receiver(fn_txt);
            if !callee_name.is_empty() && callee_name.len() <= 64 {
                calls.insert(callee_name.clone());
                let args_txt = node
                    .child_by_field_name("arguments")
                    .map(|n| node_text(n, src))
                    .unwrap_or_else(|| {
                        let full = node_text(node, src);
                        full.find('(').map(|i| &full[i..]).unwrap_or("")
                    });
                call_sites.push(CallSite {
                    line,
                    end_line: node.end_position().row + 1,
                    callee: callee_name,
                    receiver: recv_opt,
                    args: args_txt.to_string(),
                });
            }
            if let Some(qc) = normalize_qualified_call(fn_txt) {
                qualified_calls.insert(qc);
            }
        }
    } else if lang == SourceLang::Rust && kind == "macro_invocation" {
        if let Some(macro_n) = node.child_by_field_name("macro") {
            let mtxt = node_text(macro_n, src).trim();
            let (recv_opt, mname) = split_callee_and_receiver(mtxt);
            if !mname.is_empty() && mname.len() <= 64 {
                let full_txt = node_text(node, src);
                let args_txt = full_txt
                    .split_once('!')
                    .map(|(_, rest)| rest.trim())
                    .unwrap_or("");
                call_sites.push(CallSite {
                    line,
                    end_line: node.end_position().row + 1,
                    callee: format!("{mname}!"),
                    receiver: recv_opt,
                    args: args_txt.to_string(),
                });
            }
        }
    } else if lang == SourceLang::Java && kind == "method_invocation" {
        if let Some(name_n) = node.child_by_field_name("name") {
            let mname = node_text(name_n, src).trim();
            let recv_opt = node
                .child_by_field_name("object")
                .map(|n| node_text(n, src).trim().to_string())
                .filter(|s| !s.is_empty());
            if !mname.is_empty() && mname.len() <= 64 {
                calls.insert(mname.to_string());
                let args_txt = node
                    .child_by_field_name("arguments")
                    .map(|n| node_text(n, src))
                    .unwrap_or("");
                call_sites.push(CallSite {
                    line,
                    end_line: node.end_position().row + 1,
                    callee: mname.to_string(),
                    receiver: recv_opt.clone(),
                    args: args_txt.to_string(),
                });
            }
            if let Some(obj_txt) = recv_opt.as_deref() {
                let raw_q = format!("{obj_txt}.{mname}");
                if let Some(qc) = normalize_qualified_call(&raw_q) {
                    qualified_calls.insert(qc);
                }
            }
        }
    }

    // 2. Collect `if` statements & guard identifiers
    if matches!(kind, "if_statement" | "if_expression") {
        let is_else_if = node.parent().is_some_and(|p| {
            matches!(p.kind(), "else_clause" | "if_statement" | "if_expression" | "elif_clause")
                && p.child_by_field_name("alternative").is_some_and(|alt| alt.id() == node.id() || alt.start_byte() <= node.start_byte() && alt.end_byte() >= node.end_byte())
        });
        let cond = node
            .child_by_field_name("condition")
            .map(|n| node_text(n, src).trim().to_string())
            .unwrap_or_default();
        let body = node
            .child_by_field_name("consequence")
            .map(|n| node_text(n, src).to_string())
            .unwrap_or_else(|| node_text(node, src).to_string());
        let has_else = node.child_by_field_name("alternative").is_some();
        let has_return_or_err = body.contains("return")
            || body.contains("goto ")
            || body.contains("raise ")
            || body.contains("throw ")
            || body.contains("Err(")
            || body.contains("err :=")
            || body.contains("err =")
            || body.contains("Effect.fail")
            || body.contains("yield* new ");
        for tok in extract_security_tokens(&cond) {
            guard_idents.insert(tok);
        }
        if has_return_or_err {
            for tok in extract_security_tokens(&body) {
                guard_idents.insert(tok);
            }
        }
        let mut in_loop = false;
        let mut anc = node.parent();
        while let Some(p) = anc {
            let pk = p.kind();
            if matches!(
                pk,
                "for_statement"
                    | "for_in_statement"
                    | "for_expression"
                    | "while_statement"
                    | "while_expression"
                    | "loop_expression"
                    | "do_statement"
                    | "enhanced_for_statement"
                    | "for_range_loop"
                    | "arrow_function"
                    | "func_literal"
                    | "closure_expression"
                    | "lambda_expression"
                    | "lambda"
                    | "function_expression"
            ) {
                in_loop = true;
                break;
            }
            if matches!(
                pk,
                "function_declaration"
                    | "method_declaration"
                    | "function_definition"
                    | "function_item"
            ) {
                // If this named function is nested inside an outer function/method/loop,
                // it may be passed as a callback or invoked repeatedly.
                let mut outer = p.parent();
                while let Some(op) = outer {
                    if matches!(
                        op.kind(),
                        "function_declaration"
                            | "method_declaration"
                            | "function_definition"
                            | "function_item"
                            | "for_statement"
                            | "for_in_statement"
                            | "for_expression"
                            | "while_statement"
                            | "while_expression"
                            | "loop_expression"
                            | "do_statement"
                            | "enhanced_for_statement"
                            | "for_range_loop"
                    ) {
                        in_loop = true;
                        break;
                    }
                    outer = op.parent();
                }
                break;
            }
            anc = p.parent();
        }
        if_branches.push(IfBranch {
            line,
            condition: cond,
            body,
            has_else,
            is_else_if,
            has_return_or_err,
            in_loop,
        });
    }

    // 3. Collect explicit discards (`_ = foo` or tuple unpack containing `_`)
    if matches!(
        kind,
        "assignment_statement" | "short_var_declaration" | "assignment" | "let_declaration"
    ) {
        let txt = node_text(node, src);
        if let Some((lhs, rhs)) = txt.split_once(":=").or_else(|| txt.split_once('=')) {
            let lhs_t = lhs.trim();
            let rhs_t = rhs.trim();
            if lhs_t == "_" {
                let first_rhs = rhs_t
                    .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !first_rhs.is_empty() {
                    discarded_vars.push((line, first_rhs.to_string()));
                }
            } else if lhs_t.contains(',') && lhs_t.split(',').any(|p| p.trim() == "_") {
                // Multi-value unpack discarding a non-err slot (ignoring classic `x, _ := ...` on 2-tuple unless >2 values)
                let slots: Vec<&str> = lhs_t.split(',').map(|s| s.trim()).collect();
                if slots.len() >= 3 {
                    let blank_count = slots.iter().filter(|s| **s == "_").count();
                    if blank_count > 0 {
                        discarded_vars.push((line, format!("tuple_discard({blank_count} of {}) <- {}", slots.len(), rhs_t.chars().take(60).collect::<String>())));
                    }
                }
            }
        }
    }

    // 4. Collect concrete type assertions (Go `type_assertion_expression`, Python `isinstance(...)`)
    if lang == SourceLang::Go && kind == "type_assertion_expression" {
        let expr = node_text(node, src).trim().to_string();
        if let (Some(op), Some(ty)) = (
            node.child_by_field_name("operand"),
            node.child_by_field_name("type"),
        ) {
            let target_var = node_text(op, src).trim().to_string();
            let asserted_type = node_text(ty, src).trim().to_string();
            // Skip type-switch `v.(type)`
            if asserted_type != "type" && !asserted_type.is_empty() {
                type_assertions.push(TypeAssertInfo {
                    line,
                    expr,
                    target_var,
                    asserted_type,
                });
            }
        }
    } else if lang == SourceLang::Python && kind == "call" {
        let txt = node_text(node, src).trim();
        if let Some(rest) = txt.strip_prefix("isinstance(").and_then(|s| s.strip_suffix(')')) {
            if let Some((v, t)) = rest.split_once(',') {
                type_assertions.push(TypeAssertInfo {
                    line,
                    expr: txt.to_string(),
                    target_var: v.trim().to_string(),
                    asserted_type: t.trim().to_string(),
                });
            }
        }
    } else if lang == SourceLang::Java && kind == "instanceof_expression" {
        let expr = node_text(node, src).trim().to_string();
        if let (Some(left_n), Some(right_n)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) {
            let target_var = node_text(left_n, src).trim().to_string();
            let asserted_type = node_text(right_n, src).trim().to_string();
            if !target_var.is_empty() && !asserted_type.is_empty() {
                type_assertions.push(TypeAssertInfo {
                    line,
                    expr,
                    target_var,
                    asserted_type,
                });
            }
        }
    }

    // 5. Collect loops (tracking `has_continue` and assigned/cleared vars)
    if matches!(
        kind,
        "for_statement"
            | "for_in_statement"
            | "enhanced_for_statement"
            | "for_expression"
            | "while_statement"
            | "while_expression"
            | "do_statement"
            | "loop_expression"
    ) {
        let body = node_text(node, src).to_string();
        let has_continue = body.contains("continue");
        let mut assigned = BTreeSet::new();
        let mut cleared = BTreeSet::new();
        for l in body.lines() {
            let lt = l.trim();
            if lt.starts_with("if ") || lt.starts_with("elif ") || lt.starts_with("while ") {
                continue;
            }
            if let Some((lhs, rhs)) = lt
                .split_once('=')
                .filter(|(a, b)| !a.ends_with(['!', '=', '<', '>']) && !b.starts_with('='))
            {
                let lhs_clean = lhs.trim().trim_end_matches(':').trim();
                let rhs_clean = rhs.trim().trim_end_matches(';');
                for v in lhs_clean.split(',') {
                    let vn = v
                        .trim()
                        .trim_start_matches("let ")
                        .trim_start_matches("const ")
                        .trim_start_matches("var ")
                        .trim_start_matches("mut ")
                        .trim();
                    if !vn.is_empty() && vn != "_" && vn.chars().all(|c| c.is_alphanumeric() || c == '_') {
                        assigned.insert(vn.to_string());
                        if matches!(rhs_clean, "nil" | "None" | "null" | "undefined" | "NULL" | "nullptr") {
                            cleared.insert(vn.to_string());
                        }
                    }
                }
            }
        }
        loops.push(LoopInfo {
            line,
            end_line: node.end_position().row + 1,
            body,
            has_continue,
            assigned_vars: assigned,
            cleared_before_continue: cleared,
        });
    }

    let mut cursor = node.walk();
    let children: Vec<Node> = node.children(&mut cursor).collect();
    for child in children.into_iter().rev() {
        stack.push(child);
    }
    }
}

pub fn extract_security_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            cur.push(ch);
        } else {
            if cur.len() >= 3 && is_interesting_guard_ident(&cur) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    if cur.len() >= 3 && is_interesting_guard_ident(&cur) {
        out.push(cur);
    }
    out
}

fn is_interesting_guard_ident(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "resourcegroup", "subscriptionid", "subscription_id", "objectid", "domain", "audience", "email", "verified",
        "revoked", "renewal", "disablerenewal", "controlgroup", "namespace", "hasparent",
        "locked", "sealed", "restricted", "root", "roots", "issuer", "origin", "toporigin",
        "crossorigin", "rpid", "challenge", "userpresent", "userverified", "backup", "signcount",
        "counter", "fixedtpm", "fixedparent", "sensitivedataorigin", "aaguid", "x5c", "pubarea",
        "certinfo", "extradata", "checksignature", "validfor", "notafter", "notbefore", "expiry",
        "expired", "allowlist", "denylist", "allowed", "policy", "permission", "sudo", "admin",
        "userhandle", "credentialid", "attestation", "certificate", "chain", "nonce", "digest",
        "algorithm", "signature", "unused", "trailing", "empty", "magic", "flags", "strict",
        "redirect", "serialnumber", "certid", "failopen", "ocsp", "crl", "kid", "tenant",
        "nofollow", "readonly", "symlink", "o_trunc", "o_creat", "o_wronly", "o_rdwr", "o_append",
        "scope", "csrf", "host", "has_perm", "hasperm", "is_active", "isactive", "enabled",
        "disabled", "change_role", "add_user_to_group", "remove_user_from_group", "is_superuser",
        "superuser", "conditions", "wantassertionssigned",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

// =============================================================================
// Full Tree-sitter AST Extractors for C, C++, and Java (CatDog v3.0)
// =============================================================================

fn extract_c_like_param_names(sig: &str) -> Vec<String> {
    let inner = sig.trim().trim_start_matches('(').trim_end_matches(')');
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        parts.push(&inner[start..]);
    }

    let mut out = Vec::new();
    for raw in parts {
        let p = raw.split('=').next().unwrap_or(raw).trim();
        if p.is_empty() || p == "void" || p == "..." {
            continue;
        }
        // Strip array suffixes like `buf[256]`
        let before_bracket = p.split('[').next().unwrap_or(p).trim();
        if let Some(last) = before_bracket.split_whitespace().last() {
            let clean = last.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            if !clean.is_empty()
                && !matches!(
                    clean,
                    "void" | "int" | "char" | "long" | "short" | "unsigned" | "signed" | "const" | "struct"
                )
            {
                out.push(clean.to_string());
            }
        }
    }
    out
}

fn find_function_declarator<'a>(mut node: Node<'a>) -> Option<Node<'a>> {
    for _ in 0..16 {
        if node.kind() == "function_declarator" {
            return Some(node);
        }
        if let Some(inner) = node.child_by_field_name("declarator") {
            node = inner;
            continue;
        }
        let mut cursor = node.walk();
        let next = node.named_children(&mut cursor).find(|c| {
            matches!(
                c.kind(),
                "function_declarator"
                    | "pointer_declarator"
                    | "reference_declarator"
                    | "parenthesized_declarator"
                    | "attributed_declarator"
            )
        });
        if let Some(n) = next {
            node = n;
        } else {
            break;
        }
    }
    None
}

fn unwrap_declarator_name_node<'a>(mut node: Node<'a>) -> Node<'a> {
    for _ in 0..12 {
        if let Some(inner) = node.child_by_field_name("declarator") {
            node = inner;
        } else {
            break;
        }
    }
    node
}

fn extract_c_cpp_func(
    node: Node,
    rel_path: &str,
    lang: SourceLang,
    src: &[u8],
    enclosing_type: Option<&str>,
) -> Option<FunctionIR> {
    let body = node.child_by_field_name("body")?;
    let top_decl = node.child_by_field_name("declarator")?;
    let fn_decl = find_function_declarator(top_decl)?;

    let param_sig = fn_decl
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_c_like_param_names(&param_sig);

    let name_node = fn_decl
        .child_by_field_name("declarator")
        .map(unwrap_declarator_name_node)?;
    let raw_name = node_text(name_node, src).trim();
    if raw_name.is_empty() {
        return None;
    }

    let (receiver, name) = if raw_name.contains("::") {
        let segs: Vec<&str> = raw_name
            .split("::")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if segs.len() >= 2 {
            let fn_name = segs[segs.len() - 1]
                .trim_start_matches(['*', '&'])
                .to_string();
            let recv = clean_type_name(segs[segs.len() - 2]);
            (
                if recv.is_empty() {
                    enclosing_type.map(str::to_string)
                } else {
                    Some(recv)
                },
                fn_name,
            )
        } else {
            (
                enclosing_type.map(str::to_string),
                raw_name.trim_start_matches(['*', '&']).to_string(),
            )
        }
    } else {
        (
            enclosing_type.map(str::to_string),
            raw_name.trim_start_matches(['*', '&']).to_string(),
        )
    };

    if name.is_empty() || name.len() > 96 {
        return None;
    }

    Some(build_ir(
        rel_path, lang, receiver, name, node, body, params, param_sig, src,
    ))
}

fn extract_java_func(
    node: Node,
    rel_path: &str,
    src: &[u8],
    enclosing_type: Option<&str>,
) -> Option<FunctionIR> {
    let body = node.child_by_field_name("body")?;
    let name = node
        .child_by_field_name("name")
        .map(|n| node_text(n, src).trim().to_string())?;
    if name.is_empty() {
        return None;
    }
    let param_sig = node
        .child_by_field_name("parameters")
        .map(|n| node_text(n, src).to_string())
        .unwrap_or_default();
    let params = extract_c_like_param_names(&param_sig);

    let mut ir = build_ir(
        rel_path,
        SourceLang::Java,
        enclosing_type.map(str::to_string),
        name,
        node,
        body,
        params,
        param_sig,
        src,
    );

    // Capture Spring / Jakarta / Shiro method-level security annotations as guard_idents.
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "modifiers" {
            let mtxt = node_text(child, src);
            for ann in [
                "PreAuthorize",
                "PostAuthorize",
                "RolesAllowed",
                "Secured",
                "DenyAll",
                "RequiresPermissions",
                "RequiresRoles",
                "RequiresAuthentication",
            ] {
                if mtxt.contains(ann) {
                    ir.guard_idents.insert(ann.to_string());
                    ir.calls.insert(ann.to_string());
                }
            }
        }
    }

    Some(ir)
}

fn has_assignment_operator(line: &str) -> bool {
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            let prev = if i > 0 { bytes[i - 1] } else { 0 };
            let next = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
            if !matches!(prev, b'=' | b'!' | b'<' | b'>') && !matches!(next, b'=' | b'>') {
                return true;
            }
        }
    }
    line.contains("++") || line.contains("--")
}

/// Conservative check for unstructured loops (`goto`) or variable reassignments between
/// two branch lines inside a function body so single-state Z3 pruning stays fail-closed.
pub fn has_state_mutation_between(f: &FunctionIR, line_a: usize, line_b: usize) -> bool {
    let body_l = f.body_text.to_ascii_lowercase();
    if body_l.contains("goto ") || body_l.contains("\tgoto ") {
        return true;
    }
    if line_b <= line_a {
        return false;
    }
    for (idx, raw_line) in f.body_text.lines().enumerate() {
        let cur_line = f.body_start_line + idx;
        if cur_line <= line_a || cur_line > line_b {
            continue;
        }
        let code = raw_line.split("//").next().unwrap_or(raw_line).trim();
        if code.is_empty() || code.starts_with('#') || code.starts_with("return ") {
            continue;
        }
        if cur_line == line_b {
            // Catch Go/C++ if-initializer assignments on the second branch line itself
            // (e.g. `if rule = nextRule(); rule.Effect == "deny"`).
            if let Some((init_stmt, _)) = code.split_once(';') {
                if has_assignment_operator(init_stmt) {
                    return true;
                }
            }
            continue;
        }
        if has_assignment_operator(code) {
            return true;
        }
    }
    false
}
