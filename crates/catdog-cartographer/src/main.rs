use catdog_cartographer::parser::SourceLang;
use catdog_cartographer::registry::{RuleFilter, RULE_REGISTRY};
use catdog_cartographer::schema::Severity;
use catdog_cartographer::{scan_directory, scan_surface, ScanConfig};
use clap::{Parser, Subcommand};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "catdog-cartographer",
    about = "Multi-language Tree-sitter Seam Cartographer for differential & boundary-invariant auditing"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a repository directory and emit seams.json
    Scan {
        /// Directory to scan
        target_dir: PathBuf,
        /// Output path for seams.json (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Comma-separated languages (go,rust,python,ts,c,cpp,java)
        #[arg(long)]
        lang: Option<String>,
        /// Minimum severity (low, medium, high, critical)
        #[arg(long, default_value = "low")]
        min_severity: String,
        /// Include test files in scan
        #[arg(long, default_value_t = false)]
        include_tests: bool,
        /// Optional directory of declarative JSON seam rules (promoted via `catdog promote`)
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        /// Run only the cross-file Sink-to-Guard Parity Graph analyzer
        #[arg(long, default_value_t = false)]
        parity_only: bool,
        /// Comma-separated rule IDs to run (defaults to all built-in rules)
        #[arg(long)]
        only_rules: Option<String>,
        /// Comma-separated rule IDs to exclude
        #[arg(long)]
        exclude_rules: Option<String>,
    },
    /// List registered built-in structural seam rules
    Rules {
        /// Output rule registry as JSON
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Emit a ranked Trust-Boundary Surface Map of security-critical entrypoints
    Surface {
        /// Directory to map
        target_dir: PathBuf,
        /// Output JSON file (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Comma-separated languages (go,rust,python,ts,c,cpp,java)
        #[arg(long)]
        lang: Option<String>,
        /// Include test files in surface map
        #[arg(long, default_value_t = false)]
        include_tests: bool,
        /// Maximum number of ranked entries to return (0 = all)
        #[arg(long, default_value_t = 40)]
        top: usize,
        /// Optional category filter (authn_verifier, authz_policy_eval, proxy_ip_resolver, redirect_header_loop, archive_unpacker, duplicate_header_parser, crypto_pki_verifier, webhook_hmac_verifier)
        #[arg(long)]
        category: Option<String>,
    },
}

fn parse_rule_set(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Rules { json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(RULE_REGISTRY).unwrap());
            } else {
                println!("CatDog Cartographer Built-In Structural Rules ({}):", RULE_REGISTRY.len());
                for r in RULE_REGISTRY {
                    let z3 = if r.emits_z3 { " [z3]" } else { "" };
                    println!("  {:42} [{:9}]{}  {}", r.id, r.category, z3, r.description);
                }
            }
        }
        Commands::Surface {
            target_dir,
            out,
            lang,
            include_tests,
            top,
            category,
        } => {
            let mut cfg = ScanConfig {
                include_tests,
                ..ScanConfig::default()
            };
            if let Some(l) = lang {
                let parsed: Vec<SourceLang> = l
                    .split(',')
                    .filter_map(SourceLang::from_flag)
                    .collect();
                if parsed.is_empty() {
                    eprintln!("error: no valid languages in --lang={l}");
                    std::process::exit(2);
                }
                cfg.languages = parsed;
            }
            match scan_surface(&target_dir, &cfg, top, category.as_deref()) {
                Ok(report) => {
                    let json = serde_json::to_string_pretty(&report).unwrap();
                    if let Some(out_path) = out {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, &json) {
                            eprintln!("error writing {}: {e}", out_path.display());
                            std::process::exit(1);
                        }
                        eprintln!(
                            "[catdog-cartographer] surface mapped {} files ({} / {} funcs = {:.2}%) in {} ms -> {}",
                            report.scanned_files,
                            report.surface_functions,
                            report.total_functions,
                            report.surface_ratio_pct,
                            report.elapsed_ms,
                            out_path.display()
                        );
                    } else {
                        println!("{json}");
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Scan {
            target_dir,
            out,
            lang,
            min_severity,
            include_tests,
            rules_dir,
            parity_only,
            only_rules,
            exclude_rules,
        } => {
            let rule_filter = RuleFilter {
                only: only_rules.as_deref().map(parse_rule_set),
                exclude: exclude_rules
                    .as_deref()
                    .map(parse_rule_set)
                    .unwrap_or_default(),
            };
            let mut cfg = ScanConfig {
                include_tests,
                rules_dir,
                parity_only,
                rule_filter,
                ..ScanConfig::default()
            };
            if let Some(l) = lang {
                let parsed: Vec<SourceLang> = l
                    .split(',')
                    .filter_map(SourceLang::from_flag)
                    .collect();
                if parsed.is_empty() {
                    eprintln!("error: no valid languages in --lang={l}");
                    std::process::exit(2);
                }
                cfg.languages = parsed;
            }
            cfg.min_severity = Severity::from_str_opt(&min_severity).unwrap_or_else(|| {
                eprintln!("error: invalid --min-severity={min_severity}");
                std::process::exit(2);
            });

            match scan_directory(&target_dir, &cfg) {
                Ok(report) => {
                    let json = serde_json::to_string_pretty(&report).unwrap();
                    if let Some(out_path) = out {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, &json) {
                            eprintln!("error writing {}: {e}", out_path.display());
                            std::process::exit(1);
                        }
                        eprintln!(
                            "[catdog-cartographer] scanned {} files in {} ms -> {} seam candidate(s) written to {}",
                            report.scanned_files,
                            report.elapsed_ms,
                            report.candidates.len(),
                            out_path.display()
                        );
                    } else {
                        println!("{json}");
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
