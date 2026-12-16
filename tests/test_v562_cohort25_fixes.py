"""Regression tests for CatDog v5.6.2 precision, doc-intent scoping, manifest confinement, and surface-map fixes.

All fixtures are strictly synthetic and self-contained (zero third-party target paths or symbols).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from catdog.binaries import find_cartographer_bin
from catdog.falsifier import (
    _detect_documented_non_guarantee,
    _detect_explicitly_tested_behavior,
    triage_seams,
)
from catdog.manifest_stack import analyze_manifest_stack

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_v562_doc_intent_and_unit_test_scoping(tmp_path: Path) -> None:
    # 1. File-wide keyword collision in *_test.go must NOT demote unrelated function
    pkg = tmp_path / "pkg" / "store"
    pkg.mkdir(parents=True)
    store_go = pkg / "store.go"
    store_go.write_text(
        "package store\n\n"
        "func (s *Store) DeleteEntry(name string) error { return nil }\n",
        encoding="utf-8",
    )
    (pkg / "store_test.go").write_text(
        "package store\n\n"
        "func TestRedirectBehavior(t *testing.T) {\n"
        "    // Local driver has no signed endpoint, so redirect is intentionally empty.\n"
        "    _ = t\n"
        "}\n\n"
        + ("// filler line\n" * 40)
        + "func TestDeleteEntry(t *testing.T) {\n"
        "    var s Store\n"
        "    _ = s.DeleteEntry(\"a\")\n"
        "}\n",
        encoding="utf-8",
    )
    tested, note = _detect_explicitly_tested_behavior(store_go, "Store.DeleteEntry")
    assert tested is False, f"Unrelated test comment should not demote DeleteEntry: {note}"

    # Same-test-block intentional marker MUST still demote
    (pkg / "store_test.go").write_text(
        "package store\n\n"
        "func TestDeleteEntry(t *testing.T) {\n"
        "    // DeleteEntry intentionally allows relative staging paths by design.\n"
        "    var s Store\n"
        "    _ = s.DeleteEntry(\"a\")\n"
        "}\n",
        encoding="utf-8",
    )
    tested_same, note_same = _detect_explicitly_tested_behavior(store_go, "Store.DeleteEntry")
    assert tested_same is True
    assert "by design" in note_same.lower() or "intentional" in note_same.lower()

    # 2. Crash-durability `caller is responsible for flushing` must NOT demote path confinement rule
    wal_dir = tmp_path / "wal"
    wal_dir.mkdir()
    wal_rs = wal_dir / "segment.rs"
    wal_rs.write_text(
        "impl Segment {\n"
        "    /// The caller is responsible for flushing the containing directory\n"
        "    /// in order to guarantee that the segment is durable in the event of a crash.\n"
        "    pub fn create(dir: &Path) -> Result<Self> { Ok(Self) }\n"
        "}\n",
        encoding="utf-8",
    )
    hit_dur, reason_dur = _detect_documented_non_guarantee(
        wal_rs, 4, "Segment.create", tmp_path, generator="LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT"
    )
    assert hit_dur is False, f"Durability comment must not demote path rule: {reason_dur}"

    # 3. Sibling `app-config.resolver.ts` with `Public by design` on an unrelated method must NOT
    #    demote `AppConfigService.validatePair` in `app-config.service.ts`
    cfg_dir = tmp_path / "src" / "app-config"
    cfg_dir.mkdir(parents=True)
    svc_ts = cfg_dir / "app-config.service.ts"
    svc_ts.write_text(
        "export class AppConfigService {\n"
        "  validatePair(a: string, b: string) {\n"
        "    return a && b;\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (cfg_dir / "app-config.resolver.ts").write_text(
        "export class AppConfigResolver {\n"
        "  // Public by design: unauthenticated client fetches this URL before login.\n"
        "  async publicUrl() {\n"
        "    return this.appConfigService.get('PUBLIC_URL');\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    hit_sib, reason_sib = _detect_documented_non_guarantee(
        svc_ts, 2, "AppConfigService.validatePair", tmp_path, generator="sibling_drift"
    )
    assert hit_sib is False, f"Unrelated sibling resolver comment must not demote service method: {reason_sib}"

    tri = triage_seams(
        {
            "schema_version": "1.0",
            "target_root": str(tmp_path),
            "candidates": [
                {
                    "id": "SEAM-WAL",
                    "generator": "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT",
                    "severity": "high",
                    "confidence": 0.76,
                    "language": "rust",
                    "file": "wal/segment.rs",
                    "line": 4,
                    "symbol": "Segment.create",
                    "title": "Test WAL candidate",
                },
                {
                    "id": "SEAM-CFG",
                    "generator": "sibling_drift",
                    "severity": "medium",
                    "confidence": 0.72,
                    "language": "typescript",
                    "file": "src/app-config/app-config.service.ts",
                    "line": 2,
                    "symbol": "AppConfigService.validatePair",
                    "title": "Test config candidate",
                },
            ],
        },
        tmp_path,
        top_n=10,
    )
    assert tri["demoted_count"] == 0
    assert tri["active_count"] == 2


def test_v562_manifest_confinement_scoped_packages_extras_and_routers(tmp_path: Path) -> None:
    # 1. Sibling repo escape test: `../bullmq` next to `target_app` must NOT be resolved without `--search-dir`
    sibling_bullmq = tmp_path / "bullmq"
    sibling_bullmq.mkdir()
    (sibling_bullmq / "package.json").write_text(json.dumps({"name": "bullmq"}), encoding="utf-8")

    app = tmp_path / "target_app"
    (app / "api").mkdir(parents=True)
    (app / "sdk").mkdir(parents=True)
    (app / "api" / "package.json").write_text(json.dumps({"name": "@acme/api"}), encoding="utf-8")
    (app / "sdk" / "package.json").write_text(json.dumps({"name": "@acme/sdk"}), encoding="utf-8")
    (app / "package.json").write_text(
        json.dumps(
            {
                "name": "@acme/monorepo",
                "dependencies": {
                    "bullmq": "^5.0.0",
                    "@modelcontextprotocol/sdk": "^1.0.0",
                    "@vendor/api": "^2.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    res_app = analyze_manifest_stack(app, scan_sources=False)
    by_canon = {n["canonical"]: n for n in res_app["nodes"]}
    assert by_canon["bullmq"]["local_path"] is None, "Must not escape target_path into sibling ../bullmq"
    assert by_canon["@modelcontextprotocol/sdk"]["local_path"] is None, "Scoped pkg must not collide with local sdk/"
    assert by_canon["@vendor/api"]["local_path"] is None, "Scoped pkg must not collide with local api/"

    # 2. Examples dir leakage & Rust `hyper` router + Docker Compose `${VAR}` interpolation
    rs_app = tmp_path / "rust_svc"
    (rs_app / "examples" / "demo").mkdir(parents=True)
    (rs_app / "Cargo.toml").write_text(
        '[package]\nname = "rust-svc"\nversion = "0.1.0"\n'
        '[dependencies]\nhyper = "1.0"\njsonwebtoken = "9"\nreqwest = "0.12"\n',
        encoding="utf-8",
    )
    (rs_app / "examples" / "demo" / "requirements.txt").write_text("authlib==1.3\nrequests==2.32\n", encoding="utf-8")
    (rs_app / "docker-compose.yml").write_text(
        "services:\n  api:\n    image: ${SERVER_IMAGE:-local-api}:latest\n",
        encoding="utf-8",
    )
    res_rs = analyze_manifest_stack(rs_app, scan_sources=False)
    rs_canons = {n["canonical"] for n in res_rs["nodes"]}
    assert "authlib" not in rs_canons, "examples/ requirements.txt must not leak into Rust service graph"
    assert not any("${" in c for c in rs_canons), f"Unexpanded compose template leaked: {rs_canons}"
    rs_rules = {s["rule_id"] for s in res_rs["cross_repo_seams"]}
    assert "BOUNDARY-ROUTER-AUTH" in rs_rules
    assert "BOUNDARY-AGENT-HTTP" in rs_rules

    # 3. Python bracketed extras parsing (`django-allauth[mfa, socialaccount]`) + granian/django/gotenberg-client
    py_app = tmp_path / "py_svc"
    py_app.mkdir()
    (py_app / "pyproject.toml").write_text(
        '[project]\nname = "doc-mgr"\ndependencies = [\n'
        '  "granian>=1.7",\n'
        '  "django>=5.1",\n'
        '  "django-allauth[mfa, socialaccount]>=65.0",\n'
        '  "gotenberg-client>=0.9",\n'
        "]\n",
        encoding="utf-8",
    )
    res_py = analyze_manifest_stack(py_app, scan_sources=False)
    py_canons = {n["canonical"] for n in res_py["nodes"]}
    assert not any("[" in c for c in py_canons), f"Bracketed extra mangled: {py_canons}"
    py_rules = {s["rule_id"] for s in res_py["cross_repo_seams"]}
    assert {"BOUNDARY-INGRESS-ROUTER", "BOUNDARY-ROUTER-AUTH", "BOUNDARY-AGENT-HTTP"} <= py_rules


def test_v562_cartographer_precision_surface_and_exclusions(tmp_path: Path) -> None:
    proj = tmp_path / "synth_polyglot"
    (proj / "storage").mkdir(parents=True)
    (proj / "http").mkdir(parents=True)
    (proj / "web" / "components").mkdir(parents=True)
    (proj / "misc" / "bench").mkdir(parents=True)

    # 1. Rust internal storage `segments` + `Mmap::open` must NOT trigger LEXICAL_PATH;
    #    unsigned `usize` content_length must NOT trigger NEGATIVE_CONTENT_LENGTH_BYPASS;
    #    enum `parse`/`as_str` with `"x-forwarded-for"` must NOT trigger UNTRUSTED_FORWARDED_HEADER;
    #    real forwarded-header resolver MUST still trigger UNTRUSTED_FORWARDED_HEADER.
    (proj / "storage" / "segments.rs").write_text(
        "pub fn open_segments(base: &Path, id: u64) -> Result<()> {\n"
        "    let p = base.join(format!(\"seg_{id}.dat\"));\n"
        "    let _m = Mmap::open(&p)?;\n"
        "    Ok(())\n"
        "}\n"
        "pub fn read_capped(content_length: usize, limit: usize) -> usize {\n"
        "    if content_length < limit { return content_length; }\n"
        "    limit\n"
        "}\n"
        "pub fn verify_schema(base: u32) -> Result<(), &'static str> {\n"
        "    if base == 1 { migrate_v1(); return Ok(()); }\n"
        "    if base == 2 { migrate_v2(); return Ok(()); }\n"
        "    else { return Err(\"unsupported\"); }\n"
        "}\n"
        "pub struct ForwardProxyShard;\n"
        "impl ForwardProxyShard {\n"
        "    pub fn update(&self, forwarded: bool) { let _ = forwarded; }\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "http" / "enums_impl.rs").write_text(
        "// This file is auto-generated. Do not edit manually.\n"
        "impl ClientIpSource {\n"
        "    pub fn parse(s: &str) -> Option<Self> {\n"
        "        match s { \"x-forwarded-for\" => Some(Self::Xff), _ => None }\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "http" / "client_ip.rs").write_text(
        "pub fn resolve_client_ip(headers: &HeaderMap) -> Option<String> {\n"
        "    if let Some(v) = headers.get(\"x-forwarded-for\") {\n"
        "        return v.to_str().ok().map(|s| s.to_string());\n"
        "    }\n"
        "    None\n"
        "}\n",
        encoding="utf-8",
    )

    # 2. Python `Path.resolve().is_relative_to()` must NOT trigger LEXICAL_PATH;
    #    stdlib `zipfile.ZipFile.extractall()` must NOT trigger ARCHIVE_EXTRACTION_TRAVERSAL.
    (proj / "http" / "assets.py").write_text(
        "from pathlib import Path\n"
        "import zipfile\n\n"
        "def serve_asset(root: Path, rel: str) -> bytes:\n"
        "    target = (root / rel).resolve()\n"
        "    if not target.is_relative_to(root.resolve()):\n"
        "        raise ValueError('outside root')\n"
        "    return target.read_bytes()\n\n"
        "def extract_archive(zip_path: Path, dest: Path) -> None:\n"
        "    with zipfile.ZipFile(zip_path) as zf:\n"
        "        zf.extractall(dest)\n",
        encoding="utf-8",
    )

    # 3. Go cloud metadata `props.ContentLength` must NOT trigger NEGATIVE_CONTENT_LENGTH_BYPASS
    (proj / "storage" / "blob.go").write_text(
        "package storage\n"
        "func (d *Driver) Reader(props *Props, offset int64) error {\n"
        "    size := *props.ContentLength\n"
        "    if offset < size { return readBody(size) }\n"
        "    return nil\n"
        "}\n",
        encoding="utf-8",
    )

    # 4. Frontend TSX, `.servertest.ts`, `.stories.tsx`, `misc/`, and cache `invalidateCachedApiKeys`
    (proj / "web" / "components" / "LinkView.tsx").write_text(
        "export function LinkView({ forwardedProps }: any) {\n"
        "  if (location.pathname.startsWith('/share')) { window.open('/x'); }\n"
        "  localStorage.setItem('k', 'v');\n"
        "  return forwardedProps;\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "web" / "auth.servertest.ts").write_text(
        "export function verifyTokenTest(jwt: string) { return jwt; }\n",
        encoding="utf-8",
    )
    (proj / "web" / "cache.ts").write_text(
        "export async function invalidateCachedApiKeys(redis: any) {\n"
        "  await redis.del('keys'); // tls connection\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "misc" / "bench" / "runner.go").write_text(
        "package bench\nimport \"os\"\nimport \"path/filepath\"\n"
        "func writeSnap(root, name string) { _ = os.WriteFile(filepath.Join(root, name), nil, 0644) }\n",
        encoding="utf-8",
    )

    bin_path = find_cartographer_bin(REPO_ROOT)
    p_scan = subprocess.run(
        [str(bin_path), "scan", str(proj), "--min-severity", "low"],
        capture_output=True,
        text=True,
        check=True,
    )
    scan_data = json.loads(p_scan.stdout)
    cands = scan_data["candidates"]
    by_sym_gen = {(c["symbol"], c["generator"]) for c in cands}

    # Noise suppressed
    assert ("open_segments", "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT") not in by_sym_gen
    assert ("serve_asset", "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT") not in by_sym_gen
    assert ("extract_archive", "ARCHIVE_EXTRACTION_TRAVERSAL") not in by_sym_gen
    assert ("read_capped", "NEGATIVE_CONTENT_LENGTH_BYPASS") not in by_sym_gen
    assert ("Driver.Reader", "NEGATIVE_CONTENT_LENGTH_BYPASS") not in by_sym_gen
    assert ("verify_schema", "split_predicate") not in by_sym_gen
    assert not any("enums_impl.rs" in c["file"] for c in cands)
    assert not any("LinkView.tsx" in c["file"] for c in cands)
    assert not any("servertest.ts" in c["file"] for c in cands)
    assert not any("misc/" in c["file"] for c in cands)

    # Real signal retained
    assert ("resolve_client_ip", "UNTRUSTED_FORWARDED_HEADER") in by_sym_gen

    # Surface map checks
    p_surf = subprocess.run(
        [str(bin_path), "surface", str(proj), "--top", "100"],
        capture_output=True,
        text=True,
        check=True,
    )
    surf = json.loads(p_surf.stdout)["entries"]
    surf_syms = {(e["symbol"], e["category"]) for e in surf}
    assert ("ForwardProxyShard.update", "proxy_ip_resolver") not in surf_syms
    assert ("LinkView", "proxy_ip_resolver") not in surf_syms
    assert ("invalidateCachedApiKeys", "crypto_pki_verifier") not in surf_syms
    assert not any("servertest.ts" in e["file"] for e in surf)
    assert ("resolve_client_ip", "proxy_ip_resolver") in surf_syms
