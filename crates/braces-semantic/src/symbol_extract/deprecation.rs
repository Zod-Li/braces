use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;
use braces_syntax::{
    BracesLang, extract_jvm_annotations, has_jvm_annotation_any, peel_rust_attr_body,
    split_rust_meta_args,
};

const PYTHON_ENTRYPOINT_MARKERS: &[&str] = &[
    "@app.",
    "@router.",
    "@blueprint.",
    "@bp.",
    "@celery.",
    "@shared_task",
    "@click.command",
    "@typer.",
];

const JVM_ENTRYPOINT_ANNOTATIONS: &[&str] = &[
    "SpringBootApplication",
    "RestController",
    "Controller",
    "GetMapping",
    "PostMapping",
    "PutMapping",
    "DeleteMapping",
    "PatchMapping",
    "RequestMapping",
    "Scheduled",
    "KafkaListener",
    "EventListener",
];

pub(super) fn extract_deprecation_note(
    node: &Node<'_, StrDoc<BracesLang>>,
    lang: BracesLang,
) -> Option<String> {
    match lang {
        BracesLang::Rust => find_rust_deprecated_attribute(node),
        BracesLang::Go => {
            let anchor = node
                .parent()
                .filter(|p| {
                    matches!(
                        p.kind().as_ref(),
                        "type_declaration" | "const_declaration" | "var_declaration"
                    )
                })
                .unwrap_or_else(|| node.clone());
            find_preceding_marker(&anchor, "comment", "Deprecated:")
                .or_else(|| find_preceding_marker(node, "comment", "Deprecated:"))
        }
        BracesLang::Java | BracesLang::Kotlin => find_jvm_deprecated_annotation(node),
        BracesLang::Python => find_python_deprecated_decorator(node),
        BracesLang::TypeScript | BracesLang::Tsx | BracesLang::JavaScript => {
            let anchor = find_js_ts_doc_anchor(node);
            find_preceding_marker(&anchor, "comment", "@deprecated")
        }
        _ => None,
    }
}

pub(super) fn has_entrypoint_marker(node: &Node<'_, StrDoc<BracesLang>>) -> bool {
    if has_jvm_annotation_any(node, JVM_ENTRYPOINT_ANNOTATIONS) {
        return true;
    }
    if let Some(parent) = node.parent()
        && parent.kind() == "decorated_definition"
    {
        return parent.children().any(|c| {
            c.kind() == "decorator"
                && PYTHON_ENTRYPOINT_MARKERS
                    .iter()
                    .any(|m| c.text().contains(m))
        });
    }
    false
}

fn find_rust_deprecated_attribute(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == "attribute_item" {
            let raw = sib.text();
            if is_rust_deprecated_attr_text(&raw) {
                return Some(raw.trim().to_string());
            }
        } else if !sib.kind().contains("comment") {
            break;
        }
        prev = sib.prev();
    }
    None
}

fn is_rust_deprecated_attr_text(raw: &str) -> bool {
    let Some((_, body)) = peel_rust_attr_body(raw) else {
        return false;
    };
    is_rust_deprecated_meta(&body)
}

fn is_rust_deprecated_meta(meta: &str) -> bool {
    let trimmed = meta.trim();
    let head = trimmed
        .split(['(', '='])
        .next()
        .unwrap_or(trimmed)
        .trim()
        .trim_start_matches("::");
    if matches!(head, "deprecated" | "core::deprecated" | "std::deprecated") {
        return true;
    }
    if matches!(head, "cfg_attr" | "core::cfg_attr" | "std::cfg_attr")
        && let Some(open) = trimmed.find('(')
        && let Some(inner) = trimmed[open + 1..].trim_end().strip_suffix(')')
    {
        return split_rust_meta_args(inner)
            .into_iter()
            .skip(1)
            .any(is_rust_deprecated_meta);
    }
    false
}

fn find_jvm_deprecated_annotation(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let ann = extract_jvm_annotations(node)
        .into_iter()
        .find(|a| a.short_name == "Deprecated")?;
    let detail = ann
        .value_or_named("message")
        .or_else(|| ann.value_or_named("value"))
        .and_then(|v| v.as_str());
    Some(match detail {
        Some(msg) if !msg.is_empty() => format!("@Deprecated(\"{msg}\")"),
        _ => "@Deprecated".to_string(),
    })
}

fn find_python_deprecated_decorator(node: &Node<'_, StrDoc<BracesLang>>) -> Option<String> {
    let parent = node
        .parent()
        .filter(|p| p.kind() == "decorated_definition")?;
    parent
        .children()
        .find(|c| c.kind() == "decorator" && c.text().contains("deprecated"))
        .map(|d| d.text().trim().to_string())
}

fn find_js_ts_doc_anchor<'a>(
    node: &Node<'a, StrDoc<BracesLang>>,
) -> Node<'a, StrDoc<BracesLang>> {
    let mut cur = node.clone();
    if cur.kind() == "variable_declarator"
        && let Some(p) = cur.parent()
        && matches!(
            p.kind().as_ref(),
            "lexical_declaration" | "variable_declaration"
        )
    {
        cur = p;
    }
    if let Some(p) = cur.parent()
        && p.kind() == "export_statement"
    {
        return p;
    }
    cur
}

fn find_preceding_marker(
    node: &Node<'_, StrDoc<BracesLang>>,
    target_kind: &str,
    needle: &str,
) -> Option<String> {
    let mut prev = node.prev();
    while let Some(sib) = prev {
        if sib.kind() == target_kind && sib.text().contains(needle) {
            return Some(sib.text().trim().to_string());
        }
        if !sib.kind().contains("comment") && sib.kind() != "attribute_item" {
            break;
        }
        prev = sib.prev();
    }
    None
}
