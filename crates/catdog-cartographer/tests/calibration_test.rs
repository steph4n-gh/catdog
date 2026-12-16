use catdog_cartographer::{scan_directory, ScanConfig};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[test]
fn calibration_detects_all_seven_generators_and_clean_negative_is_silent() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let fixtures_dir = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("fixtures")
        .join("calibration");

    let cfg = ScanConfig {
        include_tests: true,
        ..ScanConfig::default()
    };
    let report = scan_directory(&fixtures_dir, &cfg).expect("scan calibration fixtures");
    assert!(report.scanned_files >= 3, "expected at least 3 fixture files");

    let generators: BTreeSet<&str> = report
        .candidates
        .iter()
        .map(|c| c.generator.as_str())
        .collect();

    for expected in [
        "sibling_drift",
        "struct_merge_omission",
        "unbound_subproof",
        "split_predicate",
        "wrapper_type_assert",
        "loop_fallback",
        "zero_value_fail_open",
        "key_field_aliasing",
        "cache_key_omission",
        "broken_merge_comparator",
        "dropped_security_flag_return",
    ] {
        assert!(
            generators.contains(expected),
            "missing generator `{expected}` in calibration scan; found: {generators:?}"
        );
    }

    // Ensure split_predicate emits a Z3 obligation
    let split = report
        .candidates
        .iter()
        .find(|c| c.generator == "split_predicate")
        .expect("split_predicate candidate");
    assert!(
        !split.z3_obligations.is_empty(),
        "split_predicate candidate should emit z3_obligations"
    );

    // Ensure clean_negative.go produced ZERO findings
    let neg_findings: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| c.file.ends_with("clean_negative.go"))
        .collect();
    assert!(
        neg_findings.is_empty(),
        "expected 0 findings on clean_negative.go, got: {neg_findings:?}"
    );
}
