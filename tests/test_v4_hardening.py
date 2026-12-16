"""CatDog v4.0 Hardening Tests: Real Z3 UNSAT pruning, honest CI gate, TSX parser, rule registry, and zero-leak hygiene."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from catdog.ci_gate import run_ci_gate
from catdog.cli import main as cli_main
from catdog.schema import SeamCandidate, SeamReport, Z3Obligation
from catdog.z3_seams import enrich_seam_report

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_z3_real_unsat_pruning_and_sat_witnesses() -> None:
    # 1. Negative ContentLength:
    #    - `r.ContentLength < maxMem` -> SAT_NEGATIVE_BYPASS (kept, witness content_length = -1)
    #    - `r.ContentLength >= 0 && r.ContentLength < maxMem` -> UNSAT_SAFE (pruned!)
    c_vuln = SeamCandidate(
        id="SEAM-NEG-1",
        generator="NEGATIVE_CONTENT_LENGTH_BYPASS",
        severity="high",
        confidence=0.68,
        language="go",
        file="body.go",
        line=10,
        end_line=20,
        symbol="parseBody",
        title="Candidate negative ContentLength bypass",
        z3_obligations=[
            Z3Obligation(
                kind="negative_content_length",
                vars=["content_length", "limit"],
                branch_a="r.ContentLength < maxMem",
                note="check -1",
            )
        ],
    )
    c_safe = SeamCandidate(
        id="SEAM-NEG-2",
        generator="NEGATIVE_CONTENT_LENGTH_BYPASS",
        severity="high",
        confidence=0.68,
        language="go",
        file="body_safe.go",
        line=10,
        end_line=20,
        symbol="parseBodySafe",
        title="Candidate negative ContentLength bypass",
        z3_obligations=[
            Z3Obligation(
                kind="negative_content_length",
                vars=["content_length", "limit"],
                branch_a="r.ContentLength >= 0 && r.ContentLength < maxMem",
                note="check -1 with lower bound",
            )
        ],
    )
    # 2. Split predicate with nested parens + De Morgan complement -> UNSAT_SAFE (pruned!)
    c_demorgan = SeamCandidate(
        id="SEAM-SPLIT-SAFE",
        generator="split_predicate",
        severity="medium",
        confidence=0.65,
        language="go",
        file="auth.go",
        line=30,
        end_line=45,
        symbol="checkAuth",
        title="Candidate split predicate",
        z3_obligations=[
            Z3Obligation(
                kind="split_predicate_dead_zone",
                vars=["a", "b"],
                branch_a="(a && b)",
                branch_b="(!a || !b)",
                note="De Morgan partition",
            )
        ],
    )
    # 3. Linear integer partition `x >= 2` vs `x < 2` -> UNSAT_SAFE (pruned!)
    c_int_part = SeamCandidate(
        id="SEAM-INT-SAFE",
        generator="split_predicate",
        severity="medium",
        confidence=0.65,
        language="go",
        file="ver.go",
        line=50,
        end_line=60,
        symbol="checkVersion",
        title="Candidate split predicate",
        z3_obligations=[
            Z3Obligation(
                kind="split_predicate_dead_zone",
                vars=["version"],
                branch_a="version >= 2",
                branch_b="version < 2",
                note="integer partition",
            )
        ],
    )
    # 4. True dead-zone `(a && b)` vs `c` -> SAT_DEAD_ZONE (kept!)
    c_dead = SeamCandidate(
        id="SEAM-SPLIT-DEAD",
        generator="split_predicate",
        severity="medium",
        confidence=0.65,
        language="go",
        file="tlog.go",
        line=70,
        end_line=85,
        symbol="checkLog",
        title="Candidate split predicate",
        z3_obligations=[
            Z3Obligation(
                kind="split_predicate_dead_zone",
                vars=["a", "b", "c"],
                branch_a="(a && b)",
                branch_b="c",
                note="genuine dead zone",
            )
        ],
    )

    rep = SeamReport(
        schema_version="4.0",
        target_root="/tmp/demo",
        scanned_files=5,
        languages=["go"],
        elapsed_ms=2,
        candidates=[c_vuln, c_safe, c_demorgan, c_int_part, c_dead],
    )
    enriched = enrich_seam_report(rep, prune_unsat=True)
    kept_ids = {c.id for c in enriched.candidates}
    assert kept_ids == {"SEAM-NEG-1", "SEAM-SPLIT-DEAD"}
    assert enriched.z3_pruned_count == 3
    assert c_vuln.z3_obligations[0].z3_status == "SAT_NEGATIVE_BYPASS"
    assert c_vuln.z3_obligations[0].witness["content_length"] == -1
    assert c_dead.z3_obligations[0].z3_status == "SAT_DEAD_ZONE"


def test_ci_gate_fails_loudly_without_suite_target_and_marks_advisory_only(tmp_path: Path) -> None:
    repo = tmp_path / "mini"
    repo.mkdir()
    (repo / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    # 1. Passing --suite without --target-cmd or --self-check MUST fail loudly!
    with pytest.raises(ValueError, match="requires `--target-cmd"):
        run_ci_gate(repo, suite="oci-supply-chain")

    rc = cli_main(["ci", str(repo), "--suite", "oci-supply-chain"])
    assert rc == 2

    # 2. Running without any dynamic target honestly marks `gate_mode == "advisory_only"`
    out_dir = tmp_path / "ci_out"
    res = run_ci_gate(repo, fail_on="proven", out_dir=out_dir)
    assert res["gate_mode"] == "advisory_only"
    assert res["dynamic_checks_executed"] == 0
    assert "ADVISORY ONLY" in (out_dir / "PR_COMMENT.md").read_text(encoding="utf-8")


def test_end_to_end_cartographer_v4_rules_tsx_and_z3_pruning(tmp_path: Path) -> None:
    proj = tmp_path / "polyglot_v4"
    proj.mkdir()

    # Valid TSX file must parse cleanly with LANGUAGE_TSX
    (proj / "Header.tsx").write_text(
        "export function sendPayload(headers: Headers, body: string) {\n"
        "  headers.set('Content-Length', String(body.length));\n"
        "  return <div>{body}</div>;\n"
        "}\n",
        encoding="utf-8",
    )
    # Go file with BOTH an unsafe ContentLength check and a safe ContentLength >= 0 check
    (proj / "upload.go").write_text(
        "package upload\n"
        "import \"net/http\"\n"
        "func ParseUnsafe(r *http.Request, maxMemory int64) error {\n"
        "    if r.ContentLength < maxMemory {\n"
        "        return r.ParseMultipartForm(maxMemory)\n"
        "    }\n"
        "    return nil\n"
        "}\n"
        "func ParseSafe(r *http.Request, maxMemory int64) error {\n"
        "    if r.ContentLength >= 0 && r.ContentLength < maxMemory {\n"
        "        return r.ParseMultipartForm(maxMemory)\n"
        "    }\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    out_json = tmp_path / "seams.json"
    rc = cli_main(["scan", str(proj), "--min-severity", "low", "--out", str(out_json)])
    assert rc == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    by_sym = {c["symbol"]: c for c in data["candidates"]}
    assert "sendPayload" in by_sym
    assert by_sym["sendPayload"]["generator"] == "STRING_LENGTH_AS_CONTENT_LENGTH"
    assert "ParseUnsafe" in by_sym
    assert by_sym["ParseUnsafe"]["generator"] == "NEGATIVE_CONTENT_LENGTH_BYPASS"
    assert by_sym["ParseUnsafe"]["z3_obligations"][0]["z3_status"] == "SAT_NEGATIVE_BYPASS"
    assert "ParseSafe" not in by_sym


def test_v41_precision_and_recall_improvements(tmp_path: Path) -> None:
    """Verify v4.1 general precision fixes and recall upgrades without overfitting."""
    proj = tmp_path / "v41_check"
    proj.mkdir()

    # 1. Precision: sequential `if !has_a() { return Err }` guards must NOT trigger split_predicate
    (proj / "guards.rs").write_text(
        "pub fn validate_cluster(c: &Cluster) -> Result<(), String> {\n"
        "    if !c.has_eds_config() { return Err(\"missing eds\".into()); }\n"
        "    if !c.has_ads() { return Err(\"missing ads\".into()); }\n"
        "    Ok(())\n"
        "}\n",
        encoding="utf-8",
    )
    # 2. Precision: bare `filepath.Clean(arg)` config load must NOT trigger LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT
    (proj / "config.go").write_text(
        "package cfg\nimport \"os\"\nimport \"path/filepath\"\n"
        "func LoadCert(p string) ([]byte, error) {\n"
        "    return os.ReadFile(filepath.Clean(p))\n"
        "}\n",
        encoding="utf-8",
    )
    # 3. Precision: Python exception `isinstance(e, BadRequestKeyError)` must NOT trigger wrapper_type_assert
    (proj / "err.py").write_text(
        "def handle_error(e):\n"
        "    if isinstance(e, BadRequestKeyError):\n"
        "        return 400\n"
        "    return 500\n",
        encoding="utf-8",
    )
    # 4. Recall: Rust lexical static file helper + File::open MUST trigger LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT
    (proj / "static_fs.rs").write_text(
        "pub fn sanitize_path(base: &Path, tail: &str) -> PathBuf {\n"
        "    let mut buf = PathBuf::from(base);\n"
        "    for seg in tail.split('/') {\n"
        "        if seg.starts_with(\"..\") { continue; }\n"
        "        buf.push(seg);\n"
        "    }\n"
        "    buf\n"
        "}\n"
        "pub fn serve_static(base: &Path, tail: &str) -> Result<File, Error> {\n"
        "    let p = sanitize_path(base, tail);\n"
        "    File::open(p)\n"
        "}\n",
        encoding="utf-8",
    )
    # 5. Recall: Go `IPs()` reading X-Forwarded-For without trusted-proxy check MUST trigger UNTRUSTED_FORWARDED_HEADER
    (proj / "req.go").write_text(
        "package web\n"
        "func (r *Request) IPs() []string {\n"
        "    return split(r.Header.Get(\"X-Forwarded-For\"))\n"
        "}\n",
        encoding="utf-8",
    )
    # 6. Recall: Go JWT HS256 ParseWithClaims without empty-key guard MUST trigger EMPTY_HMAC_KEY_ACCEPTANCE
    (proj / "jwt_parse.go").write_text(
        "package sec\n"
        "func ParseJWT(token string, secret string) (*jwt.Token, error) {\n"
        "    return jwt.ParseWithClaims(token, &jwt.MapClaims{}, func(t *jwt.Token) (any, error) {\n"
        "        if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok { return nil, errAlg }\n"
        "        return []byte(secret), nil\n"
        "    })\n"
        "}\n",
        encoding="utf-8",
    )

    out_json = tmp_path / "v41_seams.json"
    rc = cli_main(["scan", str(proj), "--min-severity", "low", "--out", str(out_json)])
    assert rc == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    by_sym_gen = {(c["symbol"], c["generator"]) for c in data["candidates"]}

    # Precision checks (must NOT fire)
    assert ("validate_cluster", "split_predicate") not in by_sym_gen
    assert ("LoadCert", "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT") not in by_sym_gen
    assert ("handle_error", "wrapper_type_assert") not in by_sym_gen

    # Recall checks (MUST fire)
    assert ("serve_static", "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT") in by_sym_gen
    assert ("Request.IPs", "UNTRUSTED_FORWARDED_HEADER") in by_sym_gen
    assert ("ParseJWT", "EMPTY_HMAC_KEY_ACCEPTANCE") in by_sym_gen


def test_v42_parity_graph_and_non_runtime_exclusions(tmp_path: Path) -> None:
    """Verify v4.2 fixes: Rust RwLock::write exclusion, non-runtime dirs, outbound response CL skip, and fail-closed sentinel errors."""
    proj = tmp_path / "v42_check"
    (proj / "tooling" / "release").mkdir(parents=True)
    (proj / "fuzz" / "src").mkdir(parents=True)
    (proj / "internal" / "httpdtest").mkdir(parents=True)
    (proj / "src" / "response").mkdir(parents=True)
    (proj / "src" / "sftp").mkdir(parents=True)

    # 1. Non-runtime directories (`tooling/`, `fuzz/`, `*test/`) must be skipped by default
    (proj / "tooling" / "release" / "build.ts").write_text(
        "export function writeOut(root: string, p: string) {\n"
        "  const out = path.join(root, p);\n"
        "  if (out.startsWith(root)) fs.writeFile(out, 'x');\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "fuzz" / "src" / "harness.rs").write_text(
        "pub fn run_fuzz(root: &Path, seg: &str) {\n"
        "  let p = root.join(seg);\n"
        "  if !seg.starts_with(\"..\") { let _ = File::open(p); }\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "internal" / "httpdtest" / "mockfs.go").write_text(
        "package httpdtest\nfunc create(base, name string) {\n"
        "  p := filepath.Join(base, name)\n  if strings.HasPrefix(p, base) { os.Create(p) }\n}\n",
        encoding="utf-8",
    )
    # 2. Outbound HTTP response Content-Length chunk optimization must NOT trigger NEGATIVE_CONTENT_LENGTH_BYPASS
    (proj / "src" / "response" / "file.py").write_text(
        "class ASGIFileResponse:\n"
        "    def send_body(self):\n"
        "        if self.content_length < self.chunk_size:\n"
        "            return self.read_bytes()\n",
        encoding="utf-8",
    )
    # 3. Go fail-closed sentinel error (`return nil, sftp.ErrPermissionDenied`) must NOT trigger NEGATED_UNAUTH_CRITERION_GAP
    (proj / "src" / "sftp" / "handler.go").write_text(
        "package sftp\nfunc (c *Conn) handleFilewrite(req *Request) (any, error) {\n"
        "    if !c.User.HasPerm(PermUpload, req.Path) {\n"
        "        return nil, sftp.ErrPermissionDenied\n"
        "    }\n"
        "    return nil, nil\n"
        "}\n",
        encoding="utf-8",
    )

    out_json = tmp_path / "v42_seams.json"
    rc = cli_main(["scan", str(proj), "--min-severity", "low", "--out", str(out_json)])
    assert rc == 0
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["candidates"] == [], f"Expected 0 FPs on v4.2 clean checks, got: {data['candidates']}"


def test_tracked_repo_hygiene_zero_hardcoded_paths_or_leaked_ids() -> None:
    """Generic pattern guard ensuring tracked/source files contain no local paths or internal finding IDs."""
    import re

    if (REPO_ROOT / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        rel_paths = [rel for rel in proc.stdout.splitlines() if rel]
    else:
        skip_dirs = {
            ".git",
            ".venv",
            ".pytest_cache",
            "__pycache__",
            "target",
            "runs",
            "targets",
            "node_modules",
            "dist",
            "build",
        }
        rel_paths = []
        for p in REPO_ROOT.rglob("*"):
            if not p.is_file():
                continue
            rel = p.relative_to(REPO_ROOT)
            if any(part in skip_dirs or part.endswith(".egg-info") for part in rel.parts):
                continue
            rel_paths.append(rel.as_posix())

    local_path_re = re.compile(r"/(?:Volumes|Users|opt/homebrew)/[A-Za-z0-9._-]+")
    finding_id_re = re.compile(r"\bCD-(?!TEST\b|DEMO\b)[A-Z0-9]{2,12}-[A-Z0-9-]*\d{2,}\b")
    stage_banner_re = re.compile(r"Stage\s+4\s+verified\s*:|\bCONFIRMED\s+CD-", re.IGNORECASE)

    violations: list[str] = []
    for rel in rel_paths:
        p = REPO_ROOT / rel
        if not p.is_file():
            continue
        try:
            raw = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        txt = raw.decode("utf-8", errors="ignore")
        for label, rx in (
            ("local-workspace-path", local_path_re),
            ("internal-finding-id", finding_id_re),
            ("internal-stage-banner", stage_banner_re),
        ):
            for m in rx.finditer(txt):
                violations.append(f"{rel}: matched {label} `{m.group(0)}`")
    assert not violations, "Hygiene violations in source files:\n" + "\n".join(violations)
