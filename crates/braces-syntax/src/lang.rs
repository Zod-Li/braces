use std::borrow::Cow;
use std::fmt;
use std::path::Path;
use std::str::FromStr;

use ast_grep_core::language::Language;
use ast_grep_core::matcher::{Pattern, PatternBuilder, PatternError};
use ast_grep_core::meta_var::MetaVariable;
use ast_grep_core::tree_sitter::{LanguageExt, StrDoc, TSLanguage};
use ast_grep_language::SupportLang;
use serde::{Deserialize, Deserializer, Serialize};

/// Supported core languages statically embedded into `braces`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BracesLang {
    Java,
    Kotlin,
    Python,
    Rust,
    Go,
    TypeScript,
    Tsx,
    JavaScript,
    Sql,
    Yaml,
    Json,
    Bash,
}

impl BracesLang {
    /// Detects language from a source file extension.
    #[must_use]
    pub fn from_extension(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        lookup_by_extension(&ext)
    }

    /// Returns whether structural complexity/entropy analysis applies to this language.
    #[must_use]
    pub const fn supports_entropy(self) -> bool {
        matches!(
            self,
            Self::Java
                | Self::Kotlin
                | Self::Python
                | Self::Rust
                | Self::Go
                | Self::TypeScript
                | Self::Tsx
                | Self::JavaScript
        )
    }

    /// Canonical lowercase language name.
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        lang_record(self).canonical
    }

    const fn to_support_lang(self) -> Option<SupportLang> {
        lang_record(self).support
    }
}

struct LangMeta {
    lang: BracesLang,
    canonical: &'static str,
    aliases: &'static [&'static str],
    extensions: &'static [&'static str],
    support: Option<SupportLang>,
}

const LANG_REGISTRY: &[LangMeta] = &[
    LangMeta { lang: BracesLang::Java, canonical: "java", aliases: &["java"], extensions: &["java"], support: Some(SupportLang::Java) },
    LangMeta { lang: BracesLang::Kotlin, canonical: "kotlin", aliases: &["kt", "kotlin"], extensions: &["kt", "kts"], support: Some(SupportLang::Kotlin) },
    LangMeta { lang: BracesLang::Python, canonical: "python", aliases: &["py", "python"], extensions: &["py", "pyi"], support: Some(SupportLang::Python) },
    LangMeta { lang: BracesLang::Rust, canonical: "rust", aliases: &["rs", "rust"], extensions: &["rs"], support: Some(SupportLang::Rust) },
    LangMeta { lang: BracesLang::Go, canonical: "go", aliases: &["go", "golang"], extensions: &["go"], support: Some(SupportLang::Go) },
    LangMeta { lang: BracesLang::TypeScript, canonical: "typescript", aliases: &["ts", "typescript"], extensions: &["ts", "mts", "cts"], support: Some(SupportLang::TypeScript) },
    LangMeta { lang: BracesLang::Tsx, canonical: "tsx", aliases: &["tsx"], extensions: &["tsx"], support: Some(SupportLang::Tsx) },
    LangMeta { lang: BracesLang::JavaScript, canonical: "javascript", aliases: &["js", "javascript", "jsx"], extensions: &["js", "mjs", "cjs", "jsx"], support: Some(SupportLang::JavaScript) },
    LangMeta { lang: BracesLang::Sql, canonical: "sql", aliases: &["sql", "postgres", "postgresql"], extensions: &["sql"], support: None },
    LangMeta { lang: BracesLang::Yaml, canonical: "yaml", aliases: &["yml", "yaml"], extensions: &["yml", "yaml"], support: Some(SupportLang::Yaml) },
    LangMeta { lang: BracesLang::Json, canonical: "json", aliases: &["json"], extensions: &["json"], support: Some(SupportLang::Json) },
    LangMeta { lang: BracesLang::Bash, canonical: "bash", aliases: &["sh", "bash"], extensions: &["sh", "bash"], support: Some(SupportLang::Bash) },
];

const fn lang_record(lang: BracesLang) -> &'static LangMeta {
    let mut i = 0;
    while i < LANG_REGISTRY.len() {
        if matches_lang(LANG_REGISTRY[i].lang, lang) {
            return &LANG_REGISTRY[i];
        }
        i += 1;
    }
    &LANG_REGISTRY[0]
}

const fn matches_lang(a: BracesLang, b: BracesLang) -> bool {
    (a as u8) == (b as u8)
}

pub(crate) fn lookup_by_extension(ext: &str) -> Option<BracesLang> {
    LANG_REGISTRY
        .iter()
        .find(|m| m.extensions.contains(&ext))
        .map(|m| m.lang)
}

pub(crate) fn lookup_by_alias(alias: &str) -> Option<BracesLang> {
    LANG_REGISTRY
        .iter()
        .find(|m| m.aliases.contains(&alias))
        .map(|m| m.lang)
}

impl fmt::Display for BracesLang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_name())
    }
}

impl FromStr for BracesLang {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let norm = raw.trim().to_ascii_lowercase();
        lookup_by_alias(&norm).ok_or_else(|| format!("unsupported braces language: {raw}"))
    }
}

impl<'de> Deserialize<'de> for BracesLang {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

impl Language for BracesLang {
    fn pre_process_pattern<'q>(&self, query: &'q str) -> Cow<'q, str> {
        self.to_support_lang()
            .map_or(Cow::Borrowed(query), |lang| lang.pre_process_pattern(query))
    }

    fn meta_var_char(&self) -> char {
        self.to_support_lang().map_or('$', |lang| lang.meta_var_char())
    }

    fn expando_char(&self) -> char {
        self.to_support_lang().map_or('$', |lang| lang.expando_char())
    }

    fn extract_meta_var(&self, source: &str) -> Option<MetaVariable> {
        self.to_support_lang()
            .and_then(|lang| lang.extract_meta_var(source))
    }

    fn from_path<P: AsRef<Path>>(path: P) -> Option<Self> {
        Self::from_extension(path.as_ref())
    }

    fn kind_to_id(&self, kind: &str) -> u16 {
        self.get_ts_language().id_for_node_kind(kind, true)
    }

    fn field_to_id(&self, field: &str) -> Option<u16> {
        self.get_ts_language().field_id_for_name(field).map(std::num::NonZeroU16::get)
    }

    fn build_pattern(&self, builder: &PatternBuilder) -> Result<Pattern, PatternError> {
        let mut captured_src = String::new();
        let direct = builder.build(|src| {
            captured_src.clear();
            captured_src.push_str(src);
            StrDoc::try_new(src, *self)
        });
        if crate::pattern_ctx::should_prefer_contextual_pattern(
            *self,
            &captured_src,
            direct.is_err(),
        ) && let Some(contextual) =
            crate::pattern_ctx::try_build_contextual_pattern(*self, &captured_src)
        {
            return Ok(contextual);
        }
        direct
    }
}

impl LanguageExt for BracesLang {
    fn get_ts_language(&self) -> TSLanguage {
        self.to_support_lang()
            .map_or_else(|| tree_sitter_sequel::LANGUAGE.into(), |lang| lang.get_ts_language())
    }
}
