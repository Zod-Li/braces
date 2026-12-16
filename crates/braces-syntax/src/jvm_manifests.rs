use std::fs;
use std::path::Path;

use braces_ir::ImportEdge;

/// Parsed JVM manifest identity and raw dependency edges from Maven `pom.xml` or Gradle scripts.
#[derive(Debug, Clone, Default)]
pub(crate) struct JvmManifestInfo {
    pub canonical_pkg: String,
    pub aliases: Vec<String>,
    pub raw_deps: Vec<(String, u32)>,
}

/// Parses a Maven `pom.xml` extracting `<groupId>`, `<artifactId>`, and `<dependencies>`.
pub(crate) fn parse_maven_pom(pom_path: &Path) -> Option<JvmManifestInfo> {
    let raw = fs::read_to_string(pom_path).ok()?;
    let no_comments = strip_xml_comments(&raw);
    let without_deps = strip_xml_section(&no_comments, "dependencies");
    let without_parent = strip_xml_section(&without_deps, "parent");

    let artifact = extract_first_xml_tag(&without_parent, "artifactId")
        .or_else(|| extract_first_xml_tag(&without_deps, "artifactId"))?;
    let group = extract_first_xml_tag(&without_parent, "groupId")
        .or_else(|| extract_first_xml_tag(&without_deps, "groupId"))
        .unwrap_or_default();

    let canonical_pkg = artifact.replace('_', "-");
    let mut aliases = vec![artifact.clone(), canonical_pkg.clone()];
    if !group.is_empty() {
        aliases.push(format!("{group}:{artifact}"));
        aliases.push(format!("{group}.{artifact}"));
    }
    let raw_deps = extract_pom_dependencies(&raw);
    Some(JvmManifestInfo {
        canonical_pkg,
        aliases,
        raw_deps,
    })
}

/// Parses a Gradle `build.gradle` or `build.gradle.kts` extracting `project(":a:b")` and Maven coordinates.
pub(crate) fn parse_gradle_build(gradle_path: &Path, dir_rel: &str) -> Option<JvmManifestInfo> {
    let raw = fs::read_to_string(gradle_path).ok()?;
    let leaf = dir_rel
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("<root>");
    let canonical_pkg = leaf.replace('_', "-");
    let mut aliases = vec![canonical_pkg.clone(), leaf.to_string()];
    if !dir_rel.is_empty() {
        let gradle_path_id = format!(":{}", dir_rel.replace('/', ":"));
        aliases.push(gradle_path_id);
        aliases.push(dir_rel.to_string());
    }
    let mut raw_deps = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        let line_no = u32::try_from(idx + 1).unwrap_or(1);
        extract_gradle_project_refs(code, line_no, &mut raw_deps);
        extract_gradle_coord_refs(code, line_no, &mut raw_deps);
    }
    Some(JvmManifestInfo {
        canonical_pkg,
        aliases,
        raw_deps,
    })
}

/// Converts raw JVM manifest dependencies into [`ImportEdge`] entries.
pub(crate) fn build_jvm_edges(
    rel_file: &str,
    src_pkg: &str,
    raw_deps: &[(String, u32)],
    resolve_alias: &dyn Fn(&str) -> String,
    out: &mut Vec<ImportEdge>,
) {
    for (dep, line) in raw_deps {
        let target = resolve_alias(dep);
        if !target.is_empty() && target != src_pkg {
            out.push(ImportEdge {
                source_file: rel_file.to_string(),
                source_package: src_pkg.to_string(),
                target_package: target,
                target_segments: Vec::new(),
                line: *line,
            });
        }
    }
}

fn extract_pom_dependencies(raw: &str) -> Vec<(String, u32)> {
    let mut deps = Vec::new();
    let mut search = raw;
    let mut offset = 0usize;
    while let Some(start) = search.find("<dependency>") {
        let abs_start = offset + start;
        let tail = &search[start + "<dependency>".len()..];
        let Some(end) = tail.find("</dependency>") else {
            break;
        };
        let block = &tail[..end];
        let group = extract_first_xml_tag(block, "groupId").unwrap_or_default();
        if let Some(artifact) = extract_first_xml_tag(block, "artifactId") {
            let line = line_number_at_offset(raw, abs_start);
            let coord = if group.is_empty() {
                artifact
            } else {
                format!("{group}:{artifact}")
            };
            deps.push((coord, line));
        }
        let advance = start + "<dependency>".len() + end + "</dependency>".len();
        search = &search[advance..];
        offset += advance;
    }
    deps
}

fn extract_gradle_project_refs(code: &str, line_no: u32, out: &mut Vec<(String, u32)>) {
    let mut rest = code;
    while let Some(pos) = rest.find("project(") {
        rest = &rest[pos + "project(".len()..];
        let trimmed = rest.trim_start();
        let quote = match trimmed.as_bytes().first() {
            Some(b'"') => '"',
            Some(b'\'') => '\'',
            _ => continue,
        };
        if let Some((proj, tail)) = trimmed[1..].split_once(quote) {
            let clean = proj.trim();
            if !clean.is_empty() {
                out.push((clean.to_string(), line_no));
            }
            rest = tail;
        }
    }
}

fn extract_gradle_coord_refs(code: &str, line_no: u32, out: &mut Vec<(String, u32)>) {
    let is_dep_line = [
        "implementation",
        "api",
        "compileOnly",
        "runtimeOnly",
        "testImplementation",
    ]
    .iter()
    .any(|kw| code.contains(kw));
    if !is_dep_line || code.contains("project(") {
        return;
    }
    for quote in ['"', '\''] {
        let mut iter = code.split(quote);
        let _ = iter.next();
        while let Some(lit) = iter.next() {
            let parts: Vec<&str> = lit.split(':').collect();
            if parts.len() >= 2
                && !parts[0].is_empty()
                && !parts[1].is_empty()
                && !lit.contains(char::is_whitespace)
            {
                out.push((format!("{}:{}", parts[0], parts[1]), line_no));
            }
            let _ = iter.next();
        }
    }
}

fn extract_first_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let val = xml[start..start + end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

fn strip_xml_section(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut cur = xml.to_string();
    while let Some(s) = cur.find(&open) {
        let Some(rel_e) = cur[s..].find(&close) else {
            break;
        };
        cur.replace_range(s..s + rel_e + close.len(), "");
    }
    cur
}

fn strip_xml_comments(xml: &str) -> String {
    let mut cur = xml.to_string();
    while let Some(s) = cur.find("<!--") {
        let Some(rel_e) = cur[s..].find("-->") else {
            break;
        };
        cur.replace_range(s..s + rel_e + 3, "");
    }
    cur
}

fn line_number_at_offset(raw: &str, byte_offset: usize) -> u32 {
    let prefix = &raw[..byte_offset.min(raw.len())];
    u32::try_from(prefix.bytes().filter(|&b| b == b'\n').count() + 1).unwrap_or(1)
}
