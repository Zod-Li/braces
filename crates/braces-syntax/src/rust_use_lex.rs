//! Single-source Rust `use` declaration parser and recursive tree expander.

use crate::rust_lex::{find_rust_matching_bracket, strip_rust_comments};

/// One expanded leaf item from a Rust `use` tree (`self` folded onto its parent path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustUseItem {
    pub leading_global: bool,
    pub segments: Vec<String>,
    pub is_wildcard: bool,
    pub alias: Option<String>,
}

/// Parsed `[#[attr]]* [vis] use <tree> [;]` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRustUseDecl {
    pub vis: String,
    pub leading_global: bool,
    pub clean_tree: String,
    pub items: Vec<RustUseItem>,
}

impl RustUseItem {
    /// Canonical normalized path (`a::b::*` for wildcards, `a::b` otherwise).
    #[must_use]
    pub fn canonical_path(&self) -> String {
        let joined = self.segments.join("::");
        if self.is_wildcard {
            if joined.is_empty() {
                "*".to_string()
            } else {
                format!("{joined}::*")
            }
        } else {
            joined
        }
    }

    /// Local lexical identifier bound by this item (`None` for `*`, `as _`, or bare `crate`/`self`/`super`).
    #[must_use]
    pub fn local_binding_name(&self) -> Option<&str> {
        if self.is_wildcard {
            return None;
        }
        if let Some(alias) = self.alias.as_deref() {
            return (alias != "_" && !alias.is_empty()).then_some(alias);
        }
        let last = self.segments.last()?.as_str();
        (!matches!(last, "crate" | "self" | "super" | "")).then_some(last)
    }

    /// Original exported symbol or submodule name (`None` for `*`).
    #[must_use]
    pub fn exported_name(&self) -> Option<&str> {
        if self.is_wildcard {
            return None;
        }
        self.segments.last().map(String::as_str)
    }

    /// Module `(stem, full_source)` pair for `ScopedTypeEnv` import provenance.
    #[must_use]
    pub fn module_stem_and_source(&self) -> Option<(&str, String)> {
        if self.segments.len() >= 2 {
            let parent = &self.segments[..self.segments.len() - 1];
            let stem = parent.last()?.as_str();
            return Some((stem, parent.join("::")));
        }
        let only = self.segments.first()?.as_str();
        (!matches!(only, "crate" | "self" | "super" | "")).then(|| (only, only.to_string()))
    }
}

/// Parses a full Rust `use` declaration, stripping line/nested-block comments and leading attributes.
#[must_use]
pub fn parse_rust_use_decl(raw: &str) -> Option<ParsedRustUseDecl> {
    let comment_free = strip_rust_comments(raw);
    let body = skip_leading_rust_attrs(comment_free.trim())
        .trim_end_matches(';')
        .trim();
    let (vis, after_use) = split_rust_vis_and_use(body)?;
    let trimmed_tree = after_use.trim();
    let (leading_global, tree_body) = match trimmed_tree.strip_prefix("::") {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed_tree),
    };
    let mut items = Vec::new();
    expand_tree_recursive(leading_global, &[], tree_body, &mut items);
    Some(ParsedRustUseDecl {
        vis: vis.to_string(),
        leading_global,
        clean_tree: trimmed_tree.to_string(),
        items,
    })
}

/// Expands a Rust `use` tree expression (without leading `use` keyword) into leaf [`RustUseItem`]s.
#[must_use]
pub fn expand_rust_use_tree_str(raw_tree: &str) -> Vec<RustUseItem> {
    let comment_free = strip_rust_comments(raw_tree);
    let trimmed = comment_free.trim().trim_end_matches(';').trim();
    let (leading_global, tree_body) = match trimmed.strip_prefix("::") {
        Some(rest) => (true, rest.trim_start()),
        None => (false, trimmed),
    };
    let mut items = Vec::new();
    expand_tree_recursive(leading_global, &[], tree_body, &mut items);
    items
}

/// Splits `raw` on a top-level (brace-depth 0) whitespace-bounded `"as"` keyword.
#[must_use]
fn split_rust_use_as_alias(raw: &str) -> (&str, Option<&str>) {
    let bytes = raw.as_bytes();
    let mut depth = 0usize;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth = depth.saturating_sub(1),
            b'a' if depth == 0
                && i > 0
                && bytes[i - 1].is_ascii_whitespace()
                && bytes.get(i + 1) == Some(&b's')
                && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace) =>
            {
                let lhs = raw.get(..i).map_or("", str::trim);
                let rhs = raw.get(i + 2..).map_or("", str::trim);
                return (lhs, (!rhs.is_empty()).then_some(rhs));
            }
            _ => {}
        }
    }
    (raw.trim(), None)
}

/// Splits a comma-delimited list at brace/paren/bracket depth 0.
#[must_use]
fn split_top_level_rust_list(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '{' | '(' | '[' | '<' => depth += 1,
            '}' | ')' | ']' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(seg) = s.get(start..idx).map(str::trim)
                    && !seg.is_empty()
                {
                    parts.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = s.get(start..).map(str::trim)
        && !tail.is_empty()
    {
        parts.push(tail);
    }
    parts
}

fn skip_leading_rust_attrs(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let Some(after_hash) = trimmed.strip_prefix('#') else {
            return trimmed;
        };
        let after_bang = after_hash
            .trim_start()
            .strip_prefix('!')
            .map_or(after_hash.trim_start(), str::trim_start);
        if !after_bang.starts_with('[') {
            return trimmed;
        }
        let Some(end) = find_rust_matching_bracket(after_bang) else {
            return trimmed;
        };
        let Some(next) = after_bang.get(end + 1..) else {
            return trimmed;
        };
        s = next;
    }
}

fn split_rust_vis_and_use(body: &str) -> Option<(&str, &str)> {
    if let Some(rest) = strip_use_keyword(body) {
        return Some(("", rest));
    }
    let rest_after_pub = body.strip_prefix("pub")?;
    let next = rest_after_pub.as_bytes().first().copied()?;
    if next.is_ascii_alphanumeric() || next == b'_' {
        return None;
    }
    let after_vis = skip_pub_visibility_scope(rest_after_pub.trim_start())?;
    let vis_len = body.len().saturating_sub(after_vis.len());
    let vis = body.get(..vis_len)?.trim();
    let after_use = strip_use_keyword(after_vis.trim_start())?;
    Some((vis, after_use))
}

fn skip_pub_visibility_scope(s: &str) -> Option<&str> {
    if !s.starts_with('(') {
        return Some(s);
    }
    let mut depth = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return s.get(idx + 1..);
                }
            }
            _ => {}
        }
    }
    None
}

fn strip_use_keyword(s: &str) -> Option<&str> {
    let rest = s.strip_prefix("use")?;
    let first = rest.as_bytes().first().copied()?;
    if first.is_ascii_whitespace() || first == b'{' || rest.starts_with("::") {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn expand_tree_recursive(
    leading_global: bool,
    prefix: &[String],
    tree: &str,
    out: &mut Vec<RustUseItem>,
) {
    let clean = tree.trim();
    if clean.is_empty() {
        return;
    }
    if let Some(open) = clean.find('{')
        && let Some(close) = clean.rfind('}')
        && close > open
    {
        let head = clean.get(..open).unwrap_or("").trim().trim_end_matches("::").trim();
        let next_prefix = append_path_segments(prefix, head);
        if let Some(body) = clean.get(open + 1..close) {
            for item in split_top_level_rust_list(body.trim()) {
                expand_tree_recursive(leading_global, &next_prefix, item, out);
            }
        }
        return;
    }
    push_leaf_item(leading_global, prefix, clean, out);
}

fn push_leaf_item(
    leading_global: bool,
    prefix: &[String],
    clean: &str,
    out: &mut Vec<RustUseItem>,
) {
    let (path_raw, alias_opt) = split_rust_use_as_alias(clean);
    let path_trimmed = path_raw.trim();
    if path_trimmed.is_empty() {
        return;
    }
    if path_trimmed == "*" {
        out.push(RustUseItem {
            leading_global,
            segments: prefix.to_vec(),
            is_wildcard: true,
            alias: None,
        });
        return;
    }
    let mut segs = append_path_segments(prefix, path_trimmed);
    let is_wildcard = segs.last().is_some_and(|s| s == "*");
    if is_wildcard {
        segs.pop();
    }
    if segs.len() > 1 && segs.last().is_some_and(|s| s == "self") {
        segs.pop();
    }
    if segs.is_empty() && !is_wildcard {
        return;
    }
    out.push(RustUseItem {
        leading_global,
        segments: segs,
        is_wildcard,
        alias: alias_opt.map(ToString::to_string),
    });
}

fn append_path_segments(prefix: &[String], raw_seg: &str) -> Vec<String> {
    let mut out = prefix.to_vec();
    for seg in raw_seg.split("::") {
        let clean = seg.trim();
        if !clean.is_empty() {
            out.push(clean.to_string());
        }
    }
    out
}
