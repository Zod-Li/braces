use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Canonical timestamp representation unit detected in contract types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TimeUnit {
    Seconds,
    Millis,
    Micros,
    Nanos,
    IsoString,
    Opaque,
}

/// Language-agnostic algebraic type IR normalized from SQL/Rust/Java/Python/Go/TS.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AlgebraicType {
    Bool,
    Integer,
    Float,
    Decimal,
    Text,
    Bytes,
    Timestamp(TimeUnit),
    Option(Box<AlgebraicType>),
    Sequence(Box<AlgebraicType>),
    Map(Box<AlgebraicType>, Box<AlgebraicType>),
    Named(String),
}

impl AlgebraicType {
    /// Returns whether this type permits null/none/optional absence.
    #[must_use]
    pub const fn is_nullable(&self) -> bool {
        matches!(self, Self::Option(_))
    }

    /// Strips an outer `Option(...)` wrapper, returning the inner type.
    #[must_use]
    pub fn unwrap_option(&self) -> &Self {
        match self {
            Self::Option(inner) => inner,
            other => other,
        }
    }
}

/// Numeric bit-width, signedness, or decimal scale metadata for precision-loss checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "numeric_kind", rename_all = "snake_case")]
pub enum NumericMeta {
    IntBits { bits: u8, signed: bool },
    ArbitraryInt,
    FloatBits { bits: u8 },
    DecimalScale { precision: u8, scale: u8 },
}

/// Domain refinement constraint attached to a contract field or newtype.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "refinement_kind", content = "detail", rename_all = "snake_case")]
pub enum RefinementKind {
    NonZero,
    Positive,
    NonNegative,
    BoundedRange,
    NonEmptyText,
    PatternConstrained,
    BrandedNewtype,
    SqlCheck(String),
}

/// Normalized field inside a record/table/struct/interface declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractField {
    pub original_name: String,
    pub canonical_name: String,
    pub ty: AlgebraicType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub numeric_meta: Option<NumericMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refinement: Option<RefinementKind>,
}

/// Extracted record or enum declaration used for cross-language isomorphism checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "decl_kind", rename_all = "snake_case")]
pub enum AlgebraicDeclaration {
    Record {
        name: String,
        lang: String,
        file_path: String,
        line: u32,
        fields: Vec<ContractField>,
    },
    Enum {
        name: String,
        lang: String,
        file_path: String,
        line: u32,
        variants: Vec<String>,
    },
}

/// Normalizes `camelCase`, `PascalCase`, `kebab-case`, or `snake_case` into idempotent lowercase `snake_case`.
#[must_use]
pub fn to_canonical_snake_case(ident: &str) -> String {
    let chars: Vec<char> = ident.trim().chars().collect();
    let mut out = String::with_capacity(chars.len() + 4);
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '-' | '_' | '.') || ch.is_whitespace() {
            if !out.is_empty() && !out.ends_with('_') {
                out.push('_');
            }
            continue;
        }
        if ch.is_ascii_uppercase() && should_insert_boundary(&chars, idx, &out) {
            out.push('_');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out.trim_matches('_').to_string()
}

/// Normalizes an enum variant name into idempotent `SCREAMING_SNAKE_CASE`.
#[must_use]
pub fn to_canonical_screaming_snake(variant: &str) -> String {
    to_canonical_snake_case(variant).to_ascii_uppercase()
}

fn should_insert_boundary(chars: &[char], idx: usize, out: &str) -> bool {
    if idx == 0 || out.ends_with('_') {
        return false;
    }
    let prev = chars[idx - 1];
    if prev.is_ascii_lowercase() {
        return true;
    }
    let next_is_lower = chars.get(idx + 1).is_some_and(char::is_ascii_lowercase);
    prev.is_ascii_uppercase() && next_is_lower
}
