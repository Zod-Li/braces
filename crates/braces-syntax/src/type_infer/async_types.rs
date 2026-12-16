/// Unwraps async wrapper types (`Promise<T>`, `Future<Output = T>`, `Awaitable[T]`, `Coroutine[A, B, T]`, etc.).
#[must_use]
pub(crate) fn unwrap_async_output_type(raw_type: &str) -> String {
    let mut cur = raw_type.trim();
    for _ in 0..4 {
        let Some(next) = unwrap_single_async_layer(cur) else {
            break;
        };
        if next == cur {
            break;
        }
        cur = next;
    }
    cur.to_string()
}

fn unwrap_single_async_layer(raw: &str) -> Option<&str> {
    let trimmed = braces_ir::peel_type_modifiers(raw);
    if let Some(inner) = strip_wrapper_angle(trimmed, &["Pin", "Box", "Arc", "Rc"]) {
        return unwrap_single_async_layer(inner).or(Some(inner));
    }
    if let Some(inner) = strip_wrapper_angle(
        trimmed,
        &["Promise", "CompletableFuture", "Deferred", "Future", "LocalBoxFuture", "BoxFuture"],
    ) {
        return extract_future_output(inner);
    }
    if let Some(inner) = strip_wrapper_bracket(trimmed, &["Awaitable", "Task", "Future"]) {
        return Some(inner.trim());
    }
    if let Some(inner) = strip_wrapper_bracket(trimmed, &["Coroutine", "AsyncGenerator"]) {
        let args = braces_ir::split_top_level_type_args(inner);
        return args.last().map(|s| s.trim()).filter(|s| !s.is_empty());
    }
    None
}

fn extract_future_output(inner: &str) -> Option<&str> {
    let args = braces_ir::split_top_level_type_args(inner);
    for arg in &args {
        if let Some(rest) = arg.strip_prefix("Output")
            && let Some(rhs) = rest.trim_start().strip_prefix('=')
        {
            let clean = braces_ir::strip_top_level_plus_bounds(rhs.trim());
            return (!clean.is_empty()).then_some(clean);
        }
    }
    args.into_iter()
        .rev()
        .map(str::trim)
        .find(|arg| !arg.is_empty() && !arg.starts_with('\''))
}

fn strip_wrapper_angle<'a>(raw: &'a str, wrappers: &[&str]) -> Option<&'a str> {
    if !raw.ends_with('>') {
        return None;
    }
    let (head, inner) = braces_ir::split_outer_generic(raw)?;
    let short = braces_ir::strip_type_wrappers_to_leaf(head);
    wrappers.contains(&short).then_some(inner)
}

fn strip_wrapper_bracket<'a>(raw: &'a str, wrappers: &[&str]) -> Option<&'a str> {
    if !raw.ends_with(']') {
        return None;
    }
    let (head, inner) = braces_ir::split_outer_generic(raw)?;
    let short = braces_ir::strip_type_wrappers_to_leaf(head);
    wrappers.contains(&short).then_some(inner)
}
