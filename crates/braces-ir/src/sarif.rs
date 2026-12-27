use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    DiagnosticFinding, FindingCategory, IrError, ScanReport, Severity, SourceSpan,
    StableFingerprint,
};

const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const FINGERPRINT_KEY: &str = "bracesStableFingerprint/v2";
const ASSURANCE_LEVEL_KEY: &str = "assurance_level";

/// Inserts an optional `assurance_level` entry into a SARIF 2.1.0 `PropertyBag`.
pub fn insert_sarif_assurance_level(
    properties: &mut BTreeMap<String, serde_json::Value>,
    level: crate::AssuranceLevel,
) {
    properties.insert(
        ASSURANCE_LEVEL_KEY.to_string(),
        serde_json::Value::String(level.as_str().to_string()),
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifDocument {
    #[serde(rename = "$schema", default, skip_serializing_if = "Option::is_none")]
    schema: Option<String>,
    version: String,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifRun {
    tool: SarifTool,
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifDriver {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<SarifRuleDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifRuleDescriptor {
    id: String,
    #[serde(rename = "shortDescription", default, skip_serializing_if = "Option::is_none")]
    short_description: Option<SarifMessage>,
    #[serde(rename = "fullDescription", default, skip_serializing_if = "Option::is_none")]
    full_description: Option<SarifMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifMessage {
    text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifResult {
    #[serde(rename = "ruleId")]
    rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    level: Option<String>,
    message: SarifMessage,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
    #[serde(rename = "partialFingerprints", default, skip_serializing_if = "BTreeMap::is_empty")]
    partial_fingerprints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    properties: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation")]
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation")]
    artifact_location: SarifArtifactLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SarifRegion {
    #[serde(rename = "startLine")]
    start_line: u32,
    #[serde(rename = "startColumn", default, skip_serializing_if = "Option::is_none")]
    start_column: Option<u32>,
    #[serde(rename = "endLine", default, skip_serializing_if = "Option::is_none")]
    end_line: Option<u32>,
    #[serde(rename = "endColumn", default, skip_serializing_if = "Option::is_none")]
    end_column: Option<u32>,
}

/// Serializes a `ScanReport` into a standard OASIS SARIF 2.1.0 JSON string.
pub fn to_sarif_json(report: &ScanReport) -> Result<String, IrError> {
    let mut rule_map: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());
    for finding in &report.findings {
        rule_map
            .entry(finding.rule_id.clone())
            .or_insert_with(|| (finding.message.clone(), finding.description.clone()));
        results.push(finding_to_sarif_result(finding));
    }
    let rules = rule_map
        .into_iter()
        .map(|(id, (text, desc))| SarifRuleDescriptor {
            id,
            short_description: Some(SarifMessage { text }),
            full_description: desc.map(|d| SarifMessage { text: d }),
        })
        .collect();
    let doc = SarifDocument {
        schema: Some(SARIF_SCHEMA_URI.to_string()),
        version: SARIF_VERSION.to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "braces".to_string(),
                    version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    rules,
                },
            },
            results,
        }],
    };
    Ok(serde_json::to_string_pretty(&doc)?)
}

/// Imports findings from any standard OASIS SARIF 2.1.0 JSON payload.
pub fn from_sarif_json(raw: &str) -> Result<Vec<DiagnosticFinding>, IrError> {
    let doc: SarifDocument = serde_json::from_str(raw)?;
    if doc.version != SARIF_VERSION {
        return Err(IrError::InvalidSarif(format!(
            "expected version {SARIF_VERSION}, got {}",
            doc.version
        )));
    }
    let mut out = Vec::new();
    for run in doc.runs {
        let tool = run.tool.driver.name;
        for result in run.results {
            out.push(sarif_result_to_finding(&tool, result)?);
        }
    }
    Ok(out)
}

fn finding_to_sarif_result(finding: &DiagnosticFinding) -> SarifResult {
    let mut partial_fingerprints = BTreeMap::new();
    partial_fingerprints.insert(FINGERPRINT_KEY.to_string(), finding.fingerprint.exact_id.clone());
    let mut properties = BTreeMap::new();
    properties.insert("tool".to_string(), serde_json::Value::String(finding.tool.clone()));
    properties.insert(
        "symbolQualname".to_string(),
        serde_json::Value::String(finding.fingerprint.symbol_qualname.clone()),
    );
    properties.insert(
        "astBlake3".to_string(),
        serde_json::Value::String(finding.fingerprint.normalized_ast_blake3.clone()),
    );
    properties.insert(
        "category".to_string(),
        serde_json::Value::String(category_label(finding.category).to_string()),
    );
    if let Some(reason) = &finding.suppression_reason {
        properties.insert(
            "suppressionReason".to_string(),
            serde_json::Value::String(reason.clone()),
        );
    }
    if let Some(desc) = &finding.description {
        properties.insert(
            "description".to_string(),
            serde_json::Value::String(desc.clone()),
        );
    }
    SarifResult {
        rule_id: finding.rule_id.clone(),
        level: Some(severity_to_level(finding.severity).to_string()),
        message: SarifMessage {
            text: finding.message.clone(),
        },
        locations: vec![SarifLocation {
            physical_location: SarifPhysicalLocation {
                artifact_location: SarifArtifactLocation {
                    uri: finding.file_path.clone(),
                },
                region: Some(SarifRegion {
                    start_line: finding.span.start_line.max(1),
                    start_column: Some(finding.span.start_col.max(1)),
                    end_line: Some(finding.span.end_line.max(1)),
                    end_column: Some(finding.span.end_col.max(1)),
                }),
            },
        }],
        partial_fingerprints,
        properties,
    }
}

fn sarif_result_to_finding(run_tool: &str, result: SarifResult) -> Result<DiagnosticFinding, IrError> {
    let loc = result
        .locations
        .first()
        .ok_or_else(|| IrError::InvalidSarif("result missing physicalLocation".to_string()))?;
    let region = loc.physical_location.region.as_ref();
    let start_line = region.map_or(1, |r| r.start_line.max(1));
    let span = SourceSpan {
        start_line,
        start_col: region.and_then(|r| r.start_column).unwrap_or(1).max(1),
        end_line: region.and_then(|r| r.end_line).unwrap_or(start_line).max(start_line),
        end_col: region.and_then(|r| r.end_column).unwrap_or(1).max(1),
    };
    let prop_str = |k: &str| {
        result
            .properties
            .get(k)
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
    };
    let tool = prop_str("tool").unwrap_or_else(|| run_tool.to_string());
    let symbol = prop_str("symbolQualname").unwrap_or_else(|| "<external>".to_string());
    let ast_hash = prop_str("astBlake3").unwrap_or_else(|| {
        blake3::hash(format!("{}:{start_line}:{}", loc.physical_location.artifact_location.uri, result.message.text).as_bytes())
            .to_hex()
            .to_string()
    });
    let mut fp = StableFingerprint::compute(&tool, &result.rule_id, &symbol, &ast_hash);
    if let Some(existing_id) = result.partial_fingerprints.get(FINGERPRINT_KEY) {
        fp.exact_id.clone_from(existing_id);
    }
    Ok(DiagnosticFinding {
        tool,
        rule_id: result.rule_id,
        category: parse_category(
            result
                .properties
                .get("category")
                .and_then(serde_json::Value::as_str),
        ),
        severity: level_to_severity(result.level.as_deref()),
        message: result.message.text,
        file_path: loc.physical_location.artifact_location.uri.clone(),
        span,
        fingerprint: fp,
        suppression_reason: prop_str("suppressionReason"),
        description: prop_str("description"),
        proof_class: None,
        shape_metric: None,
    })
}

const fn severity_to_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Note => "note",
    }
}

fn level_to_severity(level: Option<&str>) -> Severity {
    match level {
        Some("error") => Severity::Error,
        Some("note" | "none") => Severity::Note,
        _ => Severity::Warning,
    }
}

const CATEGORY_TABLE: &[(FindingCategory, &str)] = &[
    (FindingCategory::RuleViolation, "rule-violation"),
    (FindingCategory::EscapeHatch, "escape-hatch"),
    (FindingCategory::EntropyOutlier, "entropy-outlier"),
    (FindingCategory::PromptBudget, "prompt-budget"),
    (FindingCategory::ArchitectureDag, "architecture-dag"),
    (FindingCategory::DeadSymbol, "dead-symbol"),
    (FindingCategory::ContractDrift, "contract-drift"),
    (FindingCategory::FormalViolation, "formal-violation"),
    (FindingCategory::PluginFinding, "plugin-finding"),
    (FindingCategory::ShapeViolation, "shape-violation"),
    (FindingCategory::ToolchainGate, "toolchain-gate"),
];

fn category_label(category: FindingCategory) -> &'static str {
    CATEGORY_TABLE
        .iter()
        .find(|(cat, _)| *cat == category)
        .map_or("rule-violation", |(_, label)| *label)
}

fn parse_category(raw: Option<&str>) -> FindingCategory {
    let Some(val) = raw else {
        return FindingCategory::RuleViolation;
    };
    CATEGORY_TABLE
        .iter()
        .find(|(_, label)| *label == val)
        .map_or(FindingCategory::RuleViolation, |(cat, _)| *cat)
}
