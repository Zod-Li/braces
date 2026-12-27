use ast_grep_core::Node;
use ast_grep_core::tree_sitter::StrDoc;

use crate::BracesLang;
use crate::type_infer::ScopedTypeEnv;

pub(crate) struct TypeFieldMeta {
    pub name: String,
    pub raw_type: String,
}

pub(crate) struct ExtractedRecord {
    pub name: String,
    pub fields: Vec<TypeFieldMeta>,
    pub is_public: bool,
}

pub(super) fn collect_ts_properties_from_container(
    container: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<TypeFieldMeta>,
) {
    for prop in container.children() {
        if !matches!(
            prop.kind().as_ref(),
            "property_signature" | "public_field_definition"
        ) {
            continue;
        }
        let (Some(n), Some(t)) = (prop.field("name"), prop.field("type")) else {
            continue;
        };
        let optional = prop.children().any(|c| c.text() == "?");
        let raw = t.text().trim().trim_start_matches(':').trim().to_string();
        let eff = if optional && !raw.ends_with('?') {
            format!("{raw}?")
        } else {
            raw
        };
        out.push(TypeFieldMeta {
            name: n.text().trim().to_string(),
            raw_type: eff,
        });
    }
    collect_ts_ctor_param_properties(container, out);
}

fn collect_ts_ctor_param_properties(
    container: &Node<'_, StrDoc<BracesLang>>,
    out: &mut Vec<TypeFieldMeta>,
) {
    for ctor in container.children().filter(|c| {
        c.kind() == "method_definition"
            && c.field("name")
                .is_some_and(|n| n.text().trim() == "constructor")
    }) {
        let Some(params) = ctor.field("parameters") else {
            continue;
        };
        for param in params
            .children()
            .filter(|c| matches!(c.kind().as_ref(), "required_parameter" | "optional_parameter"))
        {
            push_ts_ctor_param_prop(&param, out);
        }
    }
}

fn push_ts_ctor_param_prop(param: &Node<'_, StrDoc<BracesLang>>, out: &mut Vec<TypeFieldMeta>) {
    let is_param_prop = param.children().any(|c| {
        matches!(c.kind().as_ref(), "accessibility_modifier" | "override_modifier")
            || c.text().trim() == "readonly"
    });
    if !is_param_prop {
        return;
    }
    let (Some(pat), Some(t)) = (param.field("pattern"), param.field("type")) else {
        return;
    };
    let name = pat.text().trim().to_string();
    if name.is_empty() {
        return;
    }
    let optional = param.kind() == "optional_parameter"
        || param.children().any(|c| c.text() == "?");
    let raw = t.text().trim().trim_start_matches(':').trim().to_string();
    let eff = if optional && !raw.ends_with('?') {
        format!("{raw}?")
    } else {
        raw
    };
    out.push(TypeFieldMeta { name, raw_type: eff });
}

pub(super) fn append_named_type_fields(
    raw_name: &str,
    type_env: &ScopedTypeEnv,
    out: &mut Vec<TypeFieldMeta>,
) {
    let Some(fields) = type_env.lookup_type_fields_map(raw_name) else {
        return;
    };
    for (name, raw_type) in fields {
        if !out.iter().any(|existing| existing.name == *name) {
            out.push(TypeFieldMeta {
                name: name.clone(),
                raw_type: raw_type.clone(),
            });
        }
    }
}
