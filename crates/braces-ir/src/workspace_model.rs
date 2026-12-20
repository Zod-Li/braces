use std::path::Path;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Language ecosystem dimension used to disambiguate co-located manifests (e.g. `go.mod` + `package.json`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Ecosystem {
    Rust,
    Python,
    Go,
    NodeTs,
    Jvm,
    Shell,
    Sql,
    Other,
}

impl Ecosystem {
    /// Classifies a relative path or filename into its language ecosystem by extension.
    #[must_use]
    pub fn from_path(rel_path: &str) -> Self {
        let ext = Path::new(rel_path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("rs") => Self::Rust,
            Some("py" | "pyi") => Self::Python,
            Some("go") => Self::Go,
            Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs") => Self::NodeTs,
            Some("java" | "kt" | "kts") => Self::Jvm,
            Some("sh" | "bash" | "zsh") => Self::Shell,
            Some("sql") => Self::Sql,
            _ => Self::Other,
        }
    }

    /// Maps a manifest filename to the ecosystem it governs.
    #[must_use]
    pub fn from_manifest_name(fname: &str) -> Option<Self> {
        match fname {
            "Cargo.toml" => Some(Self::Rust),
            "pyproject.toml" => Some(Self::Python),
            "go.mod" => Some(Self::Go),
            "package.json" => Some(Self::NodeTs),
            "pom.xml" | "build.gradle" | "build.gradle.kts" => Some(Self::Jvm),
            _ => None,
        }
    }

    /// Canonical short label used in deterministic cache and registry digests.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::Go => "go",
            Self::NodeTs => "node-ts",
            Self::Jvm => "jvm",
            Self::Shell => "shell",
            Self::Sql => "sql",
            Self::Other => "other",
        }
    }
}

/// Mutually exclusive governance and epistemic classification for every workspace path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FileClass {
    Secret,
    ControlPlane,
    ToolCache,
    PublicContract,
    TestSource,
    ProdSource,
    SqlSchema,
    WorkspaceMeta,
}

/// Optional explicit package public-surface declaration (`[[architecture.dag.packages]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackageSurfaceSpec {
    pub name: String,
    #[serde(default)]
    pub public: Vec<String>,
}

/// Canonicalizes a path relative to workspace root into forward-slash format without leading `./`.
#[must_use]
pub fn normalize_workspace_rel(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_start_matches('/').to_string()
}

const TEST_FILE_SUFFIXES: &[&str] = &[
    "_test.go",
    "_test.py",
    "_test.rs",
    "_tests.rs",
    ".test.ts",
    ".test.tsx",
    ".test.js",
    ".spec.ts",
    ".spec.tsx",
    ".spec.js",
    "test.java",
    "test.kt",
];

/// Classifies `rel_path` into its mutually exclusive [`FileClass`].
#[must_use]
pub fn classify_workspace_path(rel_path: &str) -> FileClass {
    if is_default_secret_path(rel_path) {
        return FileClass::Secret;
    }
    if is_tool_cache_path(rel_path) {
        return FileClass::ToolCache;
    }
    if is_workspace_meta_path(rel_path) {
        return FileClass::WorkspaceMeta;
    }
    if is_polyglot_test_path(rel_path) {
        return FileClass::TestSource;
    }
    if Ecosystem::from_path(rel_path) == Ecosystem::Sql {
        return FileClass::SqlSchema;
    }
    FileClass::ProdSource
}

/// Returns `true` if `rel_path` matches standard polyglot test path conventions.
#[must_use]
pub fn is_polyglot_test_path(rel_path: &str) -> bool {
    let norm = normalize_workspace_rel(rel_path);
    let lower = norm.to_ascii_lowercase();
    let segs: Vec<&str> = lower.split('/').collect();
    if segs
        .iter()
        .any(|s| matches!(*s, "tests" | "__tests__" | "test" | "spec" | "specs"))
    {
        return true;
    }
    let fname = segs.last().copied().unwrap_or("");
    fname.starts_with("test_")
        || fname == "conftest.py"
        || TEST_FILE_SUFFIXES.iter().any(|sfx| fname.ends_with(sfx))
}

/// Returns `true` if `rel_path` belongs to standard build or static-analysis tool caches.
#[must_use]
pub fn is_tool_cache_path(rel_path: &str) -> bool {
    let norm = normalize_workspace_rel(rel_path);
    norm.split('/').any(|seg| {
        matches!(
            seg,
            ".mypy_cache"
                | ".ruff_cache"
                | ".pytest_cache"
                | "__pycache__"
                | "target"
                | ".cache"
                | ".gradle"
                | ".next"
                | "node_modules"
        )
    })
}

/// Returns `true` if `rel_path` matches default secret patterns (`.env*`, private keys, `.git/config`).
#[must_use]
pub fn is_default_secret_path(rel_path: &str) -> bool {
    let norm = normalize_workspace_rel(rel_path);
    let lower = norm.to_ascii_lowercase();
    if lower == ".git/config" || lower.ends_with("/.git/config") {
        return true;
    }
    let fname = lower.rsplit('/').next().unwrap_or("");
    if fname == ".env"
        || (fname.starts_with(".env.")
            && !matches!(fname, ".env.example" | ".env.sample" | ".env.template"))
    {
        return true;
    }
    let has_secret_ext = Path::new(fname).extension().and_then(|e| e.to_str()).is_some_and(|e| {
        matches!(e, "pem" | "key" | "p12" | "pfx")
    });
    has_secret_ext
        || fname.starts_with("id_ed25519")
        || fname.starts_with("id_rsa")
}

/// Returns `true` if `rel_path` is a workspace manifest or toolchain config file.
#[must_use]
pub fn is_workspace_meta_path(rel_path: &str) -> bool {
    let fname = normalize_workspace_rel(rel_path)
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    matches!(
        fname.as_str(),
        "Cargo.toml"
            | "Cargo.lock"
            | "pyproject.toml"
            | "uv.lock"
            | "go.mod"
            | "go.sum"
            | "package.json"
            | "tsconfig.json"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
    )
}
