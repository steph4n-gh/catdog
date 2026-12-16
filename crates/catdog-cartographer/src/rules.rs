//! Declarative structural seam rule loader for `catdog-cartographer --rules-dir`.
//! Enables `catdog promote` to add calibrated, precision-gated rules without recompiling Rust.

use crate::parser::FunctionIR;
use crate::schema::{SeamCandidate, Severity};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeRule {
    pub id: String,
    pub generator: String,
    pub severity: String,
    #[serde(default = "default_confidence")]
    pub confidence: f64,
    #[serde(default)]
    pub languages: Vec<String>,
    pub title: String,
    #[serde(default)]
    pub symbol_contains_any: Vec<String>,
    #[serde(default)]
    pub param_contains_any: Vec<String>,
    #[serde(default)]
    pub body_contains_all: Vec<String>,
    #[serde(default)]
    pub body_contains_any: Vec<String>,
    #[serde(default)]
    pub body_excludes_any: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

fn default_confidence() -> f64 {
    0.88
}

pub fn load_rules_dir(dir: &Path) -> Result<Vec<DeclarativeRule>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut rules = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("read rules dir {}: {e}", dir.display()))?;
    let mut paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    paths.sort();

    for path in paths {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("read rule {}: {e}", path.display()))?;
        let rule: DeclarativeRule = serde_json::from_str(&raw)
            .map_err(|e| format!("parse rule {}: {e}", path.display()))?;
        rules.push(rule);
    }
    Ok(rules)
}

pub fn run_declarative_rules(
    funcs: &[FunctionIR],
    rules: &[DeclarativeRule],
    out: &mut Vec<SeamCandidate>,
) {
    for rule in rules {
        let sev = Severity::from_str_opt(&rule.severity).unwrap_or(Severity::High);
        let langs_l: Vec<String> = rule.languages.iter().map(|l| l.to_ascii_lowercase()).collect();

        for f in funcs {
            if !langs_l.is_empty() && !langs_l.iter().any(|l| l == f.language.as_str()) {
                continue;
            }
            let sym_l = f.full_symbol.to_ascii_lowercase();
            let param_l = f.param_sig.to_ascii_lowercase();
            let body_l = f.body_text.to_ascii_lowercase();

            if !rule.symbol_contains_any.is_empty()
                && !rule
                    .symbol_contains_any
                    .iter()
                    .any(|p| sym_l.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }
            if !rule.param_contains_any.is_empty()
                && !rule
                    .param_contains_any
                    .iter()
                    .any(|p| param_l.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }
            if !rule
                .body_contains_all
                .iter()
                .all(|p| body_l.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }
            if !rule.body_contains_any.is_empty()
                && !rule
                    .body_contains_any
                    .iter()
                    .any(|p| body_l.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }
            if rule
                .body_excludes_any
                .iter()
                .any(|p| body_l.contains(&p.to_ascii_lowercase()))
            {
                continue;
            }

            out.push(SeamCandidate {
                id: String::new(),
                generator: rule.generator.clone(),
                severity: sev,
                confidence: rule.confidence,
                language: f.language.as_str().into(),
                file: f.file.clone(),
                line: f.start_line,
                end_line: f.end_line,
                symbol: f.full_symbol.clone(),
                title: format!("[{}] {}: `{}`", rule.id, rule.title, f.full_symbol),
                evidence: json!({
                    "rule_id": rule.id,
                    "source": "declarative_rule",
                    "notes": rule.notes,
                }),
                z3_obligations: vec![],
            });
        }
    }
}
