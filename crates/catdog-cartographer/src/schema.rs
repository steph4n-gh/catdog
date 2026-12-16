use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Z3Obligation {
    pub kind: String,
    pub vars: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_a: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub branch_b: Option<String>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeamCandidate {
    pub id: String,
    pub generator: String,
    pub severity: Severity,
    pub confidence: f64,
    pub language: String,
    pub file: String,
    pub line: usize,
    pub end_line: usize,
    pub symbol: String,
    pub title: String,
    pub evidence: Value,
    #[serde(default)]
    pub z3_obligations: Vec<Z3Obligation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeamReport {
    pub schema_version: String,
    pub target_root: String,
    pub scanned_files: usize,
    pub languages: Vec<String>,
    pub elapsed_ms: u128,
    pub candidates: Vec<SeamCandidate>,
}
