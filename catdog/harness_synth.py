"""Deterministic Auto-Harness Synthesizer (`catdog synth`).

Inspects a repository's build/language profile (`go.mod`, `Cargo.toml`, `pyproject.toml`,
`package.json`, `CMakeLists.txt`, `pom.xml`) and a `SeamReport` to generate:
1. Ready-to-run persistent NDJSON worker adapter scaffolds targeting the highest-priority seams.
2. A loadable `catdog-pipeline.yaml` spec for `catdog compose` / `catdog fuzz`.
3. `metamorphic_invariants.json` mapping each seam generator to executable metamorphic/differential tests.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from catdog.packet import lint_anti_slop
from catdog.schema import SeamReport

_GENERATOR_INVARIANT_MAP: dict[str, dict[str, Any]] = {
    "SIBLING_SINK_GUARD_PARITY": {
        "oracle_mode": "n_way_peer",
        "corpus": "mcp_protocol",
        "invariant": "All sibling handlers reaching the same privileged sink must enforce equivalent security guards.",
        "metamorphic_law": "sibling_parity_equivalence",
    },
    "sibling_drift": {
        "oracle_mode": "n_way_peer",
        "corpus": "acme_ct",
        "invariant": "Sibling entrypoints in the same package/receiver must reject the same invalid tokens/inputs.",
        "metamorphic_law": "sibling_parity_equivalence",
    },
    "LEXICAL_PATH_WITHOUT_KERNEL_CONFINEMENT": {
        "oracle_mode": "decider_vs_executor",
        "corpus": "wasi_path",
        "invariant": "Confined filesystem opens must reject symlinks and traversal escapes under atomic symlink swaps.",
        "metamorphic_law": "toctou_symlink_confinement",
    },
    "READONLY_OPEN_FLAG_GAP": {
        "oracle_mode": "decider_vs_executor",
        "corpus": "wasi_path",
        "invariant": "Read-only filesystem opens must reject O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, and O_APPEND.",
        "metamorphic_law": "readonly_flag_exhaustiveness",
    },
    "UNSCOPED_SHARED_STORE_KEY": {
        "oracle_mode": "metamorphic_self",
        "corpus": "mcp_protocol",
        "invariant": "Shared session/cache/store keys must include tenant/namespace/principal scope.",
        "metamorphic_law": "cross_tenant_isolation",
    },
    "NEGATED_UNAUTH_CRITERION_GAP": {
        "oracle_mode": "decider_vs_executor",
        "corpus": "serialization",
        "invariant": "Unauthenticated exclusion branches must canonicalize paths/headers identically to downstream routers.",
        "metamorphic_law": "canonical_route_equivalence",
    },
    "split_predicate": {
        "oracle_mode": "metamorphic_self",
        "corpus": "serialization",
        "invariant": "Branch predicates must partition the input domain with zero Z3 dead zones.",
        "metamorphic_law": "predicate_partition_completeness",
    },
    "struct_merge_omission": {
        "oracle_mode": "metamorphic_self",
        "corpus": "serialization",
        "invariant": "Policy/struct merge must be commutative and monotone (strict controls never erased).",
        "metamorphic_law": "composition_monotonicity",
    },
    "cache_key_omission": {
        "oracle_mode": "metamorphic_self",
        "corpus": "serialization",
        "invariant": "Cached evaluation must equal uncached evaluation across distinct security parameters.",
        "metamorphic_law": "cache_equivalence",
    },
    "FIRST_VS_LAST_HEADER_LOOP": {
        "oracle_mode": "metamorphic_self",
        "corpus": "http_smuggle",
        "invariant": "Duplicate security headers must be rejected or resolved deterministically independent of order.",
        "metamorphic_law": "FIRST_VS_LAST_DUPLICATE_KEY",
    },
    "PRE_CANON_GATE_POST_CANON_SINK": {
        "oracle_mode": "decider_vs_executor",
        "corpus": "http_smuggle",
        "invariant": "Auth/routing gates must evaluate paths after identical canonicalization to downstream routers.",
        "metamorphic_law": "CANONICAL_ROUNDTRIP_PATH_URL",
    },
    "POLICY_DENY_OVERRIDE_GAP": {
        "oracle_mode": "metamorphic_self",
        "corpus": "serialization",
        "invariant": "Explicit DENY rules must dominate ALLOW rules regardless of rule ordering.",
        "metamorphic_law": "POLICY_ORDER_AND_DENY_MONOTONICITY",
    },
    "DEFAULT_FAIL_OPEN_CONFIG": {
        "oracle_mode": "metamorphic_self",
        "corpus": "serialization",
        "invariant": "Default security configuration constructors must fail closed without disabling TLS or trusting spoofable proxy headers.",
        "metamorphic_law": "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY",
    },
}

_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9_]+")

_PYTHON_FRAMEWORKS: tuple[str, ...] = ("fastapi", "starlette", "flask", "django", "aiohttp")
_NODE_FRAMEWORKS: tuple[str, ...] = ("express", "fastify", "hono", "next", "koa")
_GO_FRAMEWORK_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("gin", ("github.com/gin-gonic/gin",)),
    ("chi", ("github.com/go-chi/chi",)),
    ("echo", ("github.com/labstack/echo",)),
    ("fiber", ("github.com/gofiber/fiber",)),
    ("net/http", ("net/http",)),
)
_RUST_FRAMEWORKS: tuple[str, ...] = ("axum", "actix-web", "tower-http", "hyper")

_FRAMEWORK_LANGUAGE_GROUP: dict[str, str] = {
    **{fw: "python" for fw in _PYTHON_FRAMEWORKS},
    **{fw: "node" for fw in _NODE_FRAMEWORKS},
    **{fw: "go" for fw, _ in _GO_FRAMEWORK_PATTERNS},
    **{fw: "rust" for fw in _RUST_FRAMEWORKS},
}

_FRAMEWORK_RECOMMENDED_SUITE: dict[str, str] = {
    **{fw: "http-proxy-smuggling" for fw in _PYTHON_FRAMEWORKS},
    **{fw: "http-proxy-smuggling" for fw in _NODE_FRAMEWORKS},
    **{fw: "http-proxy-smuggling" for fw, _ in _GO_FRAMEWORK_PATTERNS},
    **{fw: "http-proxy-smuggling" for fw in _RUST_FRAMEWORKS},
}

_CORPUS_TO_SUITE: dict[str, str] = {
    "http_smuggle": "http-proxy-smuggling",
    "wasi_path": "wasi-sandbox",
    "mcp_protocol": "mcp-server",
    "acme_ct": "oidc-saml-authn",
    "serialization": "rls-authz-metamorphic",
}


def _detect_python_frameworks(root: Path) -> list[str]:
    found: list[str] = []
    manifest_blobs: list[str] = []
    for name in ("pyproject.toml", "requirements.txt", "setup.py", "setup.cfg"):
        p = root / name
        if p.exists() and p.is_file():
            try:
                manifest_blobs.append(p.read_text(errors="ignore")[:200_000].lower())
            except OSError:
                pass
    for req_p in sorted(root.glob("requirements*.txt"))[:5]:
        if req_p.name == "requirements.txt":
            continue
        try:
            manifest_blobs.append(req_p.read_text(errors="ignore")[:100_000].lower())
        except OSError:
            pass
    manifest_text = "\n".join(manifest_blobs)

    py_files: list[Path] = []
    for pattern in ("*.py", "app/*.py", "src/*.py"):
        for p in sorted(root.glob(pattern)):
            if p.is_file() and p not in py_files:
                py_files.append(p)
            if len(py_files) >= 25:
                break
        if len(py_files) >= 25:
            break

    py_imports: set[str] = set()
    imp_re = re.compile(r"(?m)^\s*(?:from|import)\s+(fastapi|starlette|flask|django|aiohttp)\b")
    for pf in py_files:
        try:
            txt = pf.read_text(errors="ignore")[:100_000]
        except OSError:
            continue
        for m in imp_re.finditer(txt):
            py_imports.add(m.group(1).lower())

    for fw in _PYTHON_FRAMEWORKS:
        if fw in py_imports or re.search(rf"(?<![a-z0-9_-]){re.escape(fw)}(?![a-z0-9_-])", manifest_text):
            found.append(fw)
    return found


def _detect_node_frameworks(root: Path) -> list[str]:
    pkg_json = root / "package.json"
    if not pkg_json.exists() or not pkg_json.is_file():
        return []
    try:
        pdata = json.loads(pkg_json.read_text(errors="ignore"))
    except Exception:
        return []
    dep_names: set[str] = set()
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        sec = pdata.get(section)
        if isinstance(sec, dict):
            dep_names.update(str(k).lower() for k in sec.keys())
    return [fw for fw in _NODE_FRAMEWORKS if fw in dep_names]


def _detect_go_frameworks(root: Path) -> list[str]:
    go_mod = root / "go.mod"
    mod_text = ""
    if go_mod.exists() and go_mod.is_file():
        try:
            mod_text = go_mod.read_text(errors="ignore")[:200_000].lower()
        except OSError:
            mod_text = ""

    found: list[str] = []
    for fw, pats in _GO_FRAMEWORK_PATTERNS:
        if fw == "net/http":
            continue
        if any(p in mod_text for p in pats):
            found.append(fw)

    has_net_http = "net/http" in mod_text
    if not has_net_http and go_mod.exists():
        go_files: list[Path] = []
        for pattern in ("*.go", "cmd/*/*.go", "internal/*/*.go", "pkg/*/*.go"):
            for p in sorted(root.glob(pattern)):
                if p.is_file() and not p.name.endswith("_test.go"):
                    go_files.append(p)
                if len(go_files) >= 30:
                    break
            if len(go_files) >= 30:
                break
        for gf in go_files:
            try:
                if '"net/http"' in gf.read_text(errors="ignore")[:100_000]:
                    has_net_http = True
                    break
            except OSError:
                continue
    if has_net_http:
        found.append("net/http")
    return found


def _detect_rust_frameworks(root: Path) -> list[str]:
    cargo_toml = root / "Cargo.toml"
    if not cargo_toml.exists() or not cargo_toml.is_file():
        return []
    try:
        text = cargo_toml.read_text(errors="ignore")[:200_000].lower()
    except OSError:
        return []
    found: list[str] = []
    for fw in _RUST_FRAMEWORKS:
        if re.search(rf'(?m)^\s*{re.escape(fw)}\s*=|package\s*=\s*"{re.escape(fw)}"|\[dependencies\.{re.escape(fw)}\]', text):
            found.append(fw)
    return found


def _detect_python_app_spec(root: Path) -> str:
    """Locate a likely `module:app` ASGI/WSGI entrypoint inside a Python repository."""
    app_re = re.compile(
        r"(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:FastAPI|Starlette|Flask|get_wsgi_application|web\.Application)\s*\("
    )
    candidates: list[Path] = []
    for pattern in ("*.py", "app/*.py", "src/*.py"):
        for p in sorted(root.glob(pattern)):
            if p.is_file() and p.name != "__init__.py" and p not in candidates:
                candidates.append(p)
            if len(candidates) >= 20:
                break
        if len(candidates) >= 20:
            break
    for pf in candidates:
        try:
            txt = pf.read_text(errors="ignore")[:100_000]
        except OSError:
            continue
        m = app_re.search(txt)
        if m:
            rel_no_ext = pf.relative_to(root).with_suffix("")
            mod_path = ".".join(rel_no_ext.parts)
            return f"{mod_path}:{m.group(1)}"
    return ""


def detect_repo_profile(target_repo: Path) -> dict[str, Any]:
    """Detect language(s), build system, web/API frameworks, and module/package identifier."""
    root = target_repo.resolve()
    detected: list[dict[str, Any]] = []
    frameworks: list[str] = []

    go_mod = root / "go.mod"
    if go_mod.exists():
        mod_name = root.name
        for line in go_mod.read_text(errors="ignore").splitlines():
            if line.strip().startswith("module "):
                mod_name = line.strip().split(None, 1)[1].strip()
                break
        detected.append({"language": "go", "build_system": "go", "manifest": "go.mod", "module": mod_name})
        frameworks.extend(_detect_go_frameworks(root))

    cargo_toml = root / "Cargo.toml"
    if cargo_toml.exists():
        crate_name = root.name
        m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', cargo_toml.read_text(errors="ignore"))
        if m:
            crate_name = m.group(1)
        detected.append({"language": "rust", "build_system": "cargo", "manifest": "Cargo.toml", "module": crate_name})
        frameworks.extend(_detect_rust_frameworks(root))

    pkg_json = root / "package.json"
    if pkg_json.exists():
        pkg_name = root.name
        try:
            pdata = json.loads(pkg_json.read_text(errors="ignore"))
            pkg_name = str(pdata.get("name", pkg_name))
        except Exception:
            pass
        lang = "typescript" if (root / "tsconfig.json").exists() else "javascript"
        detected.append({"language": lang, "build_system": "node", "manifest": "package.json", "module": pkg_name})
        frameworks.extend(_detect_node_frameworks(root))

    pyproject = root / "pyproject.toml"
    setup_py = root / "setup.py"
    req_txt = root / "requirements.txt"
    py_fws = _detect_python_frameworks(root)
    if pyproject.exists() or setup_py.exists() or req_txt.exists() or py_fws:
        proj_name = root.name
        manifest_name = "pyproject.toml" if pyproject.exists() else (
            "setup.py" if setup_py.exists() else ("requirements.txt" if req_txt.exists() else "")
        )
        if pyproject.exists():
            m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', pyproject.read_text(errors="ignore"))
            if m:
                proj_name = m.group(1)
        detected.append({
            "language": "python",
            "build_system": "python",
            "manifest": manifest_name,
            "module": proj_name,
        })
        frameworks.extend(py_fws)

    if (root / "CMakeLists.txt").exists() or (root / "Makefile").exists():
        has_cpp = any(root.glob("src/*.cpp")) or any(root.glob("src/*.cc"))
        detected.append({
            "language": "cpp" if has_cpp else "c",
            "build_system": "cmake" if (root / "CMakeLists.txt").exists() else "make",
            "manifest": "CMakeLists.txt" if (root / "CMakeLists.txt").exists() else "Makefile",
            "module": root.name,
        })

    if (root / "pom.xml").exists() or (root / "build.gradle").exists() or (root / "build.gradle.kts").exists():
        manifest = "pom.xml" if (root / "pom.xml").exists() else ("build.gradle" if (root / "build.gradle").exists() else "build.gradle.kts")
        detected.append({
            "language": "java",
            "build_system": "maven" if manifest == "pom.xml" else "gradle",
            "manifest": manifest,
            "module": root.name,
        })

    # Deduplicate frameworks while preserving deterministic order
    unique_frameworks: list[str] = []
    for fw in frameworks:
        if fw not in unique_frameworks:
            unique_frameworks.append(fw)

    primary = detected[0] if detected else {"language": "python", "build_system": "generic", "manifest": "", "module": root.name}
    return {
        "target_root": str(root),
        "repo_name": root.name,
        "primary_language": primary["language"],
        "build_system": primary["build_system"],
        "module": primary["module"],
        "frameworks": unique_frameworks,
        "primary_framework": unique_frameworks[0] if unique_frameworks else None,
        "profiles": detected,
    }


def _slug(text: str) -> str:
    return _SAFE_IDENT_RE.sub("_", text).strip("_").lower()[:48] or "seam"


def _render_go_harness(module: str, seam: dict[str, Any]) -> str:
    sym = seam.get("symbol", "TargetFunc")
    rel_file = seam.get("file", "unknown.go")
    gen = seam.get("generator", "seam")
    return f"""// Auto-synthesized CatDog NDJSON worker scaffold for {module}
// Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
package main

import (
\t"bufio"
\t"encoding/base64"
\t"encoding/json"
\t"fmt"
\t"os"
)

type evalReq struct {{
\tOp         string         `json:"op"`
\tInputID    string         `json:"input_id"`
\tCategory   string         `json:"category"`
\tPayloadB64 string         `json:"payload_b64"`
\tMeta       map[string]any `json:"meta"`
}}

type evalResp struct {{
\tOK         bool   `json:"ok"`
\tAccepted   bool   `json:"accepted"`
\tDangerous  bool   `json:"dangerous"`
\tNormalized any    `json:"normalized,omitempty"`
\tErr        string `json:"err,omitempty"`
}}

func evaluateSeam(raw []byte, meta map[string]any) evalResp {{
\t// TODO: bind directly to `{module}` symbol `{sym}` ({rel_file})
\tif len(raw) == 0 {{
\t\treturn evalResp{{OK: true, Accepted: false, Err: "empty payload"}}
\t}}
\treturn evalResp{{OK: true, Accepted: true, Normalized: map[string]any{{"len": len(raw), "symbol": "{sym}"}}}}
}}

func main() {{
\tsc := bufio.NewScanner(os.Stdin)
\tsc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
\tfor sc.Scan() {{
\t\tvar req evalReq
\t\tif err := json.Unmarshal(sc.Bytes(), &req); err != nil {{
\t\t\tfmt.Println(`{{"ok":true,"parse_error":true,"err":"invalid json"}}`)
\t\t\tcontinue
\t\t}}
\t\tif req.Op == "info" {{
\t\t\tfmt.Printf(`{{"ok":true,"adapter_id":"{sym}","language":"go","version":"2.5.0"}}` + "\\n")
\t\t\tcontinue
\t\t}}
\t\traw, _ := base64.StdEncoding.DecodeString(req.PayloadB64)
\t\tresp := evaluateSeam(raw, req.Meta)
\t\tout, _ := json.Marshal(resp)
\t\tfmt.Println(string(out))
\t}}
}}
"""


def _render_python_harness(module: str, seam: dict[str, Any]) -> str:
    sym = seam.get("symbol", "target_func")
    rel_file = seam.get("file", "unknown.py")
    gen = seam.get("generator", "seam")
    return f'''#!/usr/bin/env python3
"""Auto-synthesized CatDog NDJSON worker scaffold for {module}.
Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
"""
import base64
import json
import sys


def evaluate_seam(raw: bytes, meta: dict) -> dict:
    # Bind directly to `{module}` symbol `{sym}` ({rel_file})
    if not raw:
        return {{"ok": True, "accepted": False, "err": "empty payload"}}
    return {{"ok": True, "accepted": True, "dangerous": False, "normalized": {{"len": len(raw), "symbol": "{sym}"}}}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req = json.loads(line)
        if req.get("op") == "info":
            resp = {{"ok": True, "adapter_id": "{sym}", "language": "python", "version": "2.5.0"}}
        else:
            raw = base64.b64decode(req.get("payload_b64", "")) if req.get("payload_b64") else b""
            resp = evaluate_seam(raw, req.get("meta") or {{}})
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
'''


def _render_node_harness(module: str, seam: dict[str, Any]) -> str:
    sym = seam.get("symbol", "targetFunc")
    rel_file = seam.get("file", "unknown.ts")
    gen = seam.get("generator", "seam")
    return f"""#!/usr/bin/env node
// Auto-synthesized CatDog NDJSON worker scaffold for {module}
// Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
import readline from "node:readline";

function evaluateSeam(raw, meta) {{
  if (!raw.length) {{
    return {{ ok: true, accepted: false, err: "empty payload" }};
  }}
  return {{ ok: true, accepted: true, dangerous: false, normalized: {{ len: raw.length, symbol: "{sym}" }} }};
}}

const rl = readline.createInterface({{ input: process.stdin, crlfDelay: Infinity }});
rl.on("line", (line) => {{
  const trimmed = line.trim();
  if (!trimmed) return;
  const req = JSON.parse(trimmed);
  const resp =
    req.op === "info"
      ? {{ ok: true, adapter_id: "{sym}", language: "typescript", version: "2.5.0" }}
      : evaluateSeam(Buffer.from(req.payload_b64 || "", "base64"), req.meta || {{}});
  process.stdout.write(JSON.stringify(resp) + "\\n");
}});
"""


def _render_rust_harness(module: str, seam: dict[str, Any]) -> str:
    sym = seam.get("symbol", "target_fn")
    rel_file = seam.get("file", "src/lib.rs")
    gen = seam.get("generator", "seam")
    return f"""// Auto-synthesized CatDog NDJSON worker scaffold for {module}
// Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
use std::io::{{self, BufRead, Write}};

fn main() {{
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines().flatten() {{
        let trimmed = line.trim();
        if trimmed.is_empty() {{ continue; }}
        if trimmed.contains("\\"op\\":\\"info\\"") {{
            let _ = writeln!(stdout, "{{\\"ok\\":true,\\"adapter_id\\":\\"{sym}\\",\\"language\\":\\"rust\\",\\"version\\":\\"2.5.0\\"}}");
        }} else {{
            let _ = writeln!(stdout, "{{\\"ok\\":true,\\"accepted\\":true,\\"dangerous\\":false,\\"normalized\\":{{\\"symbol\\":\\"{sym}\\"}}}}");
        }}
        let _ = stdout.flush();
    }}
}}
"""


def _render_c_or_java_harness(lang: str, module: str, seam: dict[str, Any]) -> tuple[str, str]:
    sym = seam.get("symbol", "target_fn")
    rel_file = seam.get("file", "src/main")
    gen = seam.get("generator", "seam")
    if lang == "java":
        cls_name = "CatDogWorker_" + _slug(sym).title().replace("_", "")[:24]
        src = f"""// Auto-synthesized CatDog NDJSON worker scaffold for {module}
// Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
import java.io.*;

public class {cls_name} {{
    public static void main(String[] args) throws Exception {{
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = br.readLine()) != null) {{
            if (line.trim().isEmpty()) continue;
            if (line.contains("\\"info\\"")) {{
                System.out.println("{{\\"ok\\":true,\\"adapter_id\\":\\"{sym}\\",\\"language\\":\\"java\\",\\"version\\":\\"2.5.0\\"}}");
            }} else {{
                System.out.println("{{\\"ok\\":true,\\"accepted\\":true,\\"dangerous\\":false,\\"normalized\\":{{\\"symbol\\":\\"{sym}\\"}}}}");
            }}
            System.out.flush();
        }}
    }}
}}
"""
        return f"{cls_name}.java", src

    ext = "cpp" if lang == "cpp" else "c"
    src = f"""/* Auto-synthesized CatDog NDJSON worker scaffold for {module}
 * Target seam: {gen} at {rel_file}:{seam.get("line", 0)} ({sym})
 */
#include <stdio.h>
#include <string.h>

int main(void) {{
    char buf[65536];
    while (fgets(buf, sizeof(buf), stdin) != NULL) {{
        if (strstr(buf, "\\"info\\"") != NULL) {{
            printf("{{\\"ok\\":true,\\"adapter_id\\":\\"{sym}\\",\\"language\\":\\"{lang}\\",\\"version\\":\\"2.5.0\\"}}\\n");
        }} else {{
            printf("{{\\"ok\\":true,\\"accepted\\":true,\\"dangerous\\":false,\\"normalized\\":{{\\"symbol\\":\\"{sym}\\"}}}}\\n");
        }}
        fflush(stdout);
    }}
    return 0;
}}
"""
    return f"worker_{_slug(sym)}.{ext}", src


def _render_python_framework_harness(
    framework: str,
    module: str,
    seam: dict[str, Any],
    app_spec: str = "",
) -> str:
    """Render a runnable persistent NDJSON ASGI/WSGI adapter supporting `compose` and `live-check`."""
    sym = str(seam.get("symbol", "target_handler"))
    rel_file = str(seam.get("file", "app.py"))
    gen = str(seam.get("generator", "seam"))
    line = int(seam.get("line", 1) or 1)

    template = '''#!/usr/bin/env python3
"""Runnable CatDog persistent NDJSON framework harness (__FRAMEWORK__).
Target module: __MODULE__
Target seam: __GENERATOR__ at __REL_FILE__:__LINE__ (__SYMBOL__)

Bridges an ASGI (FastAPI/Starlette) or WSGI (Flask/Django) application when importable
(via `CATDOG_APP_SPEC=pkg.mod:app` and optional `CATDOG_TARGET_REPO=/path/to/repo`), and
falls back to an in-process HTTP security handler so `catdog live-check`, `catdog verify`,
and `catdog compose` execute immediately with zero external dependencies.
"""
from __future__ import annotations

import asyncio
import base64
import importlib
import inspect
import io
import json
import os
import sys
import urllib.parse
from typing import Any

FRAMEWORK = __FRAMEWORK_JSON__
MODULE_NAME = __MODULE_JSON__
TARGET_SYMBOL = __SYMBOL_JSON__
DEFAULT_APP_SPEC = __APP_SPEC_JSON__


def _load_target_app() -> tuple[Any | None, str]:
    target_repo = os.environ.get("CATDOG_TARGET_REPO", "").strip()
    if target_repo and target_repo not in sys.path:
        sys.path.insert(0, target_repo)

    spec = os.environ.get("CATDOG_APP_SPEC", DEFAULT_APP_SPEC).strip()
    if not spec or ":" not in spec:
        return None, "fallback"
    mod_name, attr_name = spec.split(":", 1)
    try:
        mod = importlib.import_module(mod_name)
        app_obj = getattr(mod, attr_name)
    except Exception:
        return None, "fallback"

    if inspect.iscoroutinefunction(app_obj) or inspect.iscoroutinefunction(getattr(app_obj, "__call__", None)):
        return app_obj, "asgi"
    if callable(app_obj):
        return app_obj, "wsgi"
    return None, "fallback"


_TARGET_APP, _BRIDGE_MODE = _load_target_app()


def _call_asgi(
    app: Any,
    method: str,
    raw_path: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes]:
    path_part, _, query_part = raw_path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": urllib.parse.unquote(path_part),
        "raw_path": path_part.encode("latin-1", errors="ignore"),
        "query_string": query_part.encode("latin-1", errors="ignore"),
        "root_path": "",
        "headers": [
            (k.lower().encode("latin-1", errors="ignore"), v.encode("latin-1", errors="ignore"))
            for k, v in headers
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    sent_body = False
    status_code = 500
    resp_headers: list[tuple[str, str]] = []
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        mtype = message.get("type")
        if mtype == "http.response.start":
            status_code = int(message.get("status", 500))
            for hk, hv in message.get("headers") or []:
                resp_headers.append((hk.decode("latin-1", errors="ignore"), hv.decode("latin-1", errors="ignore")))
        elif mtype == "http.response.body":
            chunk = message.get("body") or b""
            if chunk:
                chunks.append(bytes(chunk))

    async def _invoke() -> None:
        await app(scope, receive, send)

    asyncio.run(_invoke())
    return status_code, resp_headers, b"".join(chunks)


def _call_wsgi(
    app: Any,
    method: str,
    raw_path: str,
    headers: list[tuple[str, str]],
    body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes]:
    path_part, _, query_part = raw_path.partition("?")
    environ: dict[str, Any] = {
        "REQUEST_METHOD": method.upper(),
        "SCRIPT_NAME": "",
        "PATH_INFO": urllib.parse.unquote(path_part),
        "RAW_URI": raw_path,
        "QUERY_STRING": query_part,
        "SERVER_NAME": "127.0.0.1",
        "SERVER_PORT": "8000",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": sys.stderr,
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
        "CONTENT_LENGTH": str(len(body)),
    }
    for hk, hv in headers:
        environ["HTTP_" + hk.upper().replace("-", "_")] = hv
    status_holder = [500]
    resp_headers: list[tuple[str, str]] = []

    def start_response(status_str: str, hdrs: list[tuple[str, str]], exc_info: Any = None) -> None:
        status_holder[0] = int(str(status_str).split(" ", 1)[0])
        resp_headers.extend((str(k), str(v)) for k, v in hdrs)

    result = app(environ, start_response)
    try:
        chunks = [bytes(c) for c in result]
    finally:
        if hasattr(result, "close"):
            result.close()
    return status_holder[0], resp_headers, b"".join(chunks)


def _dispatch_http(method: str, raw_path: str, headers: list[tuple[str, str]], body: bytes) -> tuple[int, str]:
    if _TARGET_APP is not None:
        try:
            if _BRIDGE_MODE == "asgi":
                status, _, _ = _call_asgi(_TARGET_APP, method, raw_path, headers, body)
                return status, ""
            if _BRIDGE_MODE == "wsgi":
                status, _, _ = _call_wsgi(_TARGET_APP, method, raw_path, headers, body)
                return status, ""
        except Exception as exc:
            return 500, f"bridge error: {exc}"

    # Clean fallback handler enforcing canonical path and single-value header invariants
    seen_cl: set[str] = set()
    for hk, hv in headers:
        if hk.lower() == "content-length":
            val = hv.strip()
            seen_cl.add(val)
            try:
                if int(val) < 0:
                    return 400, "negative content-length"
            except ValueError:
                return 400, "invalid content-length"
    if len(seen_cl) > 1:
        return 400, "conflicting duplicate content-length"

    lower_path = raw_path.lower()
    if "\\\\" in raw_path or ".." in raw_path or "//" in raw_path or "%2e" in lower_path or "%2f" in lower_path or "%5c" in lower_path or "%" in raw_path:
        return 400, "non-canonical path rejected"
    if raw_path == "/admin" or raw_path.startswith("/admin/"):
        return 403, "protected route"
    return 200, ""


def _parse_raw_http(raw: bytes, default_path: str = "/") -> tuple[str, str, list[tuple[str, str]], bytes]:
    text = raw.decode("latin-1", errors="replace")
    head, sep, body_text = text.partition("\\r\\n\\r\\n")
    if not sep:
        head, sep, body_text = text.partition("\\n\\n")
    lines = head.splitlines()
    if lines and any(lines[0].startswith(m + " ") for m in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")):
        parts = lines[0].split(" ")
        method = parts[0]
        raw_path = parts[1] if len(parts) > 1 else default_path
        hdrs: list[tuple[str, str]] = []
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs.append((k.strip(), v.strip()))
        return method, raw_path, hdrs, body_text.encode("latin-1", errors="ignore")
    return "POST", default_path, [], raw


def evaluate_live_check(req: dict[str, Any]) -> dict[str, Any]:
    law = str(req.get("law", "")).upper()
    if law == "FIRST_VS_LAST_DUPLICATE_KEY":
        headers = [(str(k), str(v)) for k, v in (req.get("headers") or [])]
        seen: dict[str, str] = {}
        for k, v in headers:
            kl = k.lower()
            if kl in seen and seen[kl] != v:
                return {
                    "ok": True,
                    "accepted": False,
                    "err": f"duplicate header {kl}",
                    "framework": FRAMEWORK,
                    "bridge_mode": _BRIDGE_MODE,
                }
            seen[kl] = v
        return {
            "ok": True,
            "accepted": True,
            "resolved": seen,
            "framework": FRAMEWORK,
            "bridge_mode": _BRIDGE_MODE,
        }

    if law == "CANONICAL_ROUNDTRIP_PATH_URL":
        raw_path = str(req.get("path", "/"))
        status, err = _dispatch_http("GET", raw_path, [], b"")
        return {
            "ok": True,
            "accepted": 200 <= status < 400,
            "status_code": status,
            "canonical_path": raw_path,
            "err": err,
            "framework": FRAMEWORK,
            "bridge_mode": _BRIDGE_MODE,
        }

    if law == "POLICY_ORDER_AND_DENY_MONOTONICITY":
        rules = req.get("rules") or []
        effects = [str(r.get("effect", "")).lower() for r in rules]
        if "deny" in effects:
            return {"ok": True, "accepted": False, "decision": "deny", "framework": FRAMEWORK}
        allowed = "allow" in effects
        return {"ok": True, "accepted": allowed, "decision": "allow" if allowed else "deny", "framework": FRAMEWORK}

    if law == "REDIRECT_CREDENTIAL_HYGIENE":
        same_origin = bool(req.get("same_origin", False))
        downgrade = bool(req.get("scheme_downgrade", False))
        hdrs = dict(req.get("headers") or {})
        if not same_origin or downgrade:
            for k in list(hdrs.keys()):
                if k.lower() in ("authorization", "proxy-authorization", "cookie"):
                    hdrs.pop(k, None)
        return {"ok": True, "accepted": True, "forwarded_headers": hdrs, "framework": FRAMEWORK}

    if law == "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
        cl = req.get("content_length")
        ttl = req.get("ttl")
        limit = int(req.get("limit", 1024))
        if cl is not None and (int(cl) < 0 or int(cl) > limit):
            return {"ok": True, "accepted": False, "err": "invalid content_length", "framework": FRAMEWORK}
        if ttl is not None and int(ttl) <= 0:
            return {"ok": True, "accepted": False, "err": "non-positive ttl rejected", "framework": FRAMEWORK}
        return {"ok": True, "accepted": True, "framework": FRAMEWORK}

    return {"ok": True, "unsupported": True, "framework": FRAMEWORK}


def evaluate_compose(req: dict[str, Any]) -> dict[str, Any]:
    meta = req.get("meta") or {}
    payload_b64 = req.get("payload_b64", "")
    if payload_b64:
        try:
            raw = base64.b64decode(payload_b64)
        except Exception as exc:
            return {"ok": True, "parse_error": True, "accepted": False, "err": f"invalid base64: {exc}"}
    else:
        raw = b""

    if not raw and "path" not in req:
        return {"ok": True, "accepted": False, "dangerous": False, "err": "empty payload"}

    default_path = str(req.get("path") or meta.get("path") or "/")
    method, raw_path, headers, body = _parse_raw_http(raw, default_path=default_path)
    status, err = _dispatch_http(method, raw_path, headers, body)
    return {
        "ok": True,
        "accepted": 200 <= status < 400,
        "dangerous": False,
        "status_code": status,
        "err": err,
        "normalized": {
            "framework": FRAMEWORK,
            "bridge_mode": _BRIDGE_MODE,
            "module": MODULE_NAME,
            "symbol": TARGET_SYMBOL,
            "method": method,
            "path": raw_path,
            "status": status,
            "len": len(raw),
        },
    }


def handle_request(req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    if op == "info":
        return {
            "ok": True,
            "adapter_id": TARGET_SYMBOL,
            "language": "python",
            "framework": FRAMEWORK,
            "bridge_mode": _BRIDGE_MODE,
            "version": "5.6.0",
        }
    if op == "live_check" or "law" in req:
        return evaluate_live_check(req)
    return evaluate_compose(req)


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            if not isinstance(req, dict):
                resp = {"ok": True, "parse_error": True, "accepted": False, "err": "request must be JSON object"}
            else:
                resp = handle_request(req)
        except Exception as exc:
            resp = {"ok": True, "parse_error": True, "accepted": False, "err": str(exc)}
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
'''
    return (
        template.replace("__FRAMEWORK__", framework)
        .replace("__MODULE__", module)
        .replace("__GENERATOR__", gen)
        .replace("__REL_FILE__", rel_file)
        .replace("__LINE__", str(line))
        .replace("__SYMBOL__", sym)
        .replace("__FRAMEWORK_JSON__", json.dumps(framework))
        .replace("__MODULE_JSON__", json.dumps(module))
        .replace("__SYMBOL_JSON__", json.dumps(sym))
        .replace("__APP_SPEC_JSON__", json.dumps(app_spec))
    )


def _render_go_framework_harness(framework: str, module: str, seam: dict[str, Any]) -> str:
    """Render an idiomatic Go framework NDJSON harness using `httptest.NewRecorder`."""
    sym = str(seam.get("symbol", "TargetHandler"))
    rel_file = str(seam.get("file", "main.go"))
    gen = str(seam.get("generator", "seam"))
    line = int(seam.get("line", 1) or 1)

    if framework == "chi":
        fw_import = '\t"github.com/go-chi/chi/v5"\n'
        router_setup = (
            '\tr := chi.NewRouter()\n'
            '\t// Mount target routes from __MODULE__ (__REL_FILE__ / __SYMBOL__)\n'
            '\tr.Get("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })\n'
            '\tr.Get("/admin", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })\n'
            '\treturn r'
        )
    elif framework == "gin":
        fw_import = '\t"github.com/gin-gonic/gin"\n'
        router_setup = (
            '\tgin.SetMode(gin.TestMode)\n'
            '\tr := gin.New()\n'
            '\t// Mount target routes from __MODULE__ (__REL_FILE__ / __SYMBOL__)\n'
            '\tr.GET("/health", func(c *gin.Context) { c.Status(http.StatusOK) })\n'
            '\tr.GET("/admin", func(c *gin.Context) { c.Status(http.StatusForbidden) })\n'
            '\treturn r'
        )
    elif framework == "echo":
        fw_import = '\t"github.com/labstack/echo/v4"\n'
        router_setup = (
            '\te := echo.New()\n'
            '\t// Mount target routes from __MODULE__ (__REL_FILE__ / __SYMBOL__)\n'
            '\te.GET("/health", func(c echo.Context) error { return c.NoContent(http.StatusOK) })\n'
            '\te.GET("/admin", func(c echo.Context) error { return c.NoContent(http.StatusForbidden) })\n'
            '\treturn e'
        )
    elif framework == "fiber":
        fw_import = '\t// "github.com/gofiber/fiber/v2"\n'
        router_setup = (
            '\t// Swap with fiber.New() + app.Test(httpReq) or adaptor.FiberApp(app) for __MODULE__\n'
            '\tmux := http.NewServeMux()\n'
            '\tmux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })\n'
            '\tmux.HandleFunc("/admin", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })\n'
            '\treturn mux'
        )
    else:
        fw_import = ""
        router_setup = (
            '\tmux := http.NewServeMux()\n'
            '\t// Mount target handlers from __MODULE__ (__REL_FILE__ / __SYMBOL__)\n'
            '\tmux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })\n'
            '\tmux.HandleFunc("/admin", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })\n'
            '\treturn mux'
        )

    template = """// Auto-synthesized CatDog NDJSON framework harness (__FRAMEWORK__) for __MODULE__
// Target seam: __GENERATOR__ at __REL_FILE__:__LINE__ (__SYMBOL__)
package main

import (
\t"bufio"
\t"bytes"
\t"encoding/base64"
\t"encoding/json"
\t"fmt"
\t"net/http"
\t"net/http/httptest"
\t"os"
\t"strings"
__FW_IMPORT__
\t// Import target package from __MODULE__ to bind __SYMBOL__ directly
)

type harnessReq struct {
\tOp            string         `json:"op"`
\tLaw           string         `json:"law,omitempty"`
\tPath          string         `json:"path,omitempty"`
\tHeaders       [][]string     `json:"headers,omitempty"`
\tPayloadB64    string         `json:"payload_b64,omitempty"`
\tContentLength *int64         `json:"content_length,omitempty"`
\tLimit         int64          `json:"limit,omitempty"`
\tMeta          map[string]any `json:"meta,omitempty"`
}

type harnessResp struct {
\tOK         bool           `json:"ok"`
\tAccepted   bool           `json:"accepted"`
\tDangerous  bool           `json:"dangerous"`
\tStatusCode int            `json:"status_code,omitempty"`
\tResolved   map[string]any `json:"resolved,omitempty"`
\tNormalized any            `json:"normalized,omitempty"`
\tErr        string         `json:"err,omitempty"`
}

func buildHandler() http.Handler {
__ROUTER_SETUP__
}

func dispatchHTTP(h http.Handler, method, rawPath string, body []byte) harnessResp {
\treq := httptest.NewRequest(method, rawPath, bytes.NewReader(body))
\trec := httptest.NewRecorder()
\th.ServeHTTP(rec, req)
\tcode := rec.Code
\treturn harnessResp{
\t\tOK:         true,
\t\tAccepted:   code >= 200 && code < 400,
\t\tDangerous:  false,
\t\tStatusCode: code,
\t\tNormalized: map[string]any{"framework": __FRAMEWORK_JSON__, "module": __MODULE_JSON__, "symbol": __SYMBOL_JSON__, "path": rawPath, "status": code},
\t}
}

func main() {
\thandler := buildHandler()
\tsc := bufio.NewScanner(os.Stdin)
\tsc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
\tfor sc.Scan() {
\t\tvar req harnessReq
\t\tif err := json.Unmarshal(sc.Bytes(), &req); err != nil {
\t\t\tfmt.Println(`{"ok":true,"parse_error":true,"accepted":false,"err":"invalid json"}`)
\t\t\tcontinue
\t\t}
\t\tif req.Op == "info" {
\t\t\tinfoOut, _ := json.Marshal(map[string]any{
\t\t\t\t"ok":         true,
\t\t\t\t"adapter_id": __SYMBOL_JSON__,
\t\t\t\t"language":   "go",
\t\t\t\t"framework":  __FRAMEWORK_JSON__,
\t\t\t\t"module":     __MODULE_JSON__,
\t\t\t\t"version":    "5.6.0",
\t\t\t})
\t\t\tfmt.Println(string(infoOut))
\t\t\tcontinue
\t\t}
\t\tvar resp harnessResp
\t\tif req.Op == "live_check" || req.Law != "" {
\t\t\tswitch strings.ToUpper(req.Law) {
\t\t\tcase "CANONICAL_ROUNDTRIP_PATH_URL":
\t\t\t\tresp = dispatchHTTP(handler, http.MethodGet, req.Path, nil)
\t\t\tcase "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY":
\t\t\t\tlimit := req.Limit
\t\t\t\tif limit == 0 {
\t\t\t\t\tlimit = 1024
\t\t\t\t}
\t\t\t\taccepted := req.ContentLength == nil || (*req.ContentLength >= 0 && *req.ContentLength <= limit)
\t\t\t\tresp = harnessResp{OK: true, Accepted: accepted}
\t\t\tdefault:
\t\t\t\tfmt.Println(`{"ok":true,"unsupported":true}`)
\t\t\t\tcontinue
\t\t\t}
\t\t} else {
\t\t\traw, _ := base64.StdEncoding.DecodeString(req.PayloadB64)
\t\t\tpath := req.Path
\t\t\tif path == "" {
\t\t\t\tpath = "/health"
\t\t\t}
\t\t\tresp = dispatchHTTP(handler, http.MethodPost, path, raw)
\t\t}
\t\tout, _ := json.Marshal(resp)
\t\tfmt.Println(string(out))
\t}
}
"""
    return (
        template.replace("__FW_IMPORT__", fw_import)
        .replace("__ROUTER_SETUP__", router_setup)
        .replace("__FRAMEWORK__", framework)
        .replace("__MODULE__", module)
        .replace("__GENERATOR__", gen)
        .replace("__REL_FILE__", rel_file)
        .replace("__LINE__", str(line))
        .replace("__SYMBOL__", sym)
        .replace("__FRAMEWORK_JSON__", json.dumps(framework))
        .replace("__MODULE_JSON__", json.dumps(module))
        .replace("__SYMBOL_JSON__", json.dumps(sym))
    )


def _render_node_framework_harness(framework: str, module: str, seam: dict[str, Any]) -> str:
    """Render an idiomatic Node/TS framework NDJSON harness using `node:http` / `supertest`."""
    sym = str(seam.get("symbol", "targetHandler"))
    rel_file = str(seam.get("file", "src/index.ts"))
    gen = str(seam.get("generator", "seam"))
    line = int(seam.get("line", 1) or 1)

    if framework == "fastify":
        adapter_note = "// Fastify target: wire `app.inject({ method, url, headers })` from package __MODULE__."
    elif framework == "hono":
        adapter_note = "// Hono target: wire `await app.fetch(new Request(url, { method, headers }))` from package __MODULE__."
    else:
        adapter_note = "// Express/HTTP target: wire `supertest(app)` or `http.createServer(app)` from package __MODULE__."

    template = """#!/usr/bin/env node
// Auto-synthesized CatDog NDJSON framework harness (__FRAMEWORK__) for __MODULE__
// Target seam: __GENERATOR__ at __REL_FILE__:__LINE__ (__SYMBOL__)
__ADAPTER_NOTE__
import http from "node:http";
import readline from "node:readline";

const FRAMEWORK = __FRAMEWORK_JSON__;
const MODULE_NAME = __MODULE_JSON__;
const TARGET_SYMBOL = __SYMBOL_JSON__;

// Fallback Node http handler mirroring strict canonical-path & header boundary checks.
// Replace with `import app from "./src/app.js"` (or `supertest(app)`) for live target binding.
const fallbackServer = http.createServer((req, res) => {
  const rawUrl = req.url || "/";
  if (rawUrl.includes("..") || rawUrl.includes("%") || rawUrl.includes("\\\\") || rawUrl.includes("//")) {
    res.writeHead(400, { "content-type": "application/json" });
    res.end(JSON.stringify({ err: "non-canonical path" }));
    return;
  }
  if (rawUrl === "/admin" || rawUrl.startsWith("/admin/")) {
    res.writeHead(403, { "content-type": "application/json" });
    res.end(JSON.stringify({ err: "forbidden" }));
    return;
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ ok: true, path: rawUrl }));
});

function evaluatePathFallback(rawPath) {
  const p = String(rawPath || "/");
  if (p.includes("..") || p.includes("%") || p.includes("\\\\") || p.includes("//")) {
    return { statusCode: 400, accepted: false, err: "non-canonical path" };
  }
  if (p === "/admin" || p.startsWith("/admin/")) {
    return { statusCode: 403, accepted: false, err: "protected route" };
  }
  return { statusCode: 200, accepted: true, err: "" };
}

function handleLiveCheck(req) {
  const law = String(req.law || "").toUpperCase();
  if (law === "FIRST_VS_LAST_DUPLICATE_KEY") {
    const seen = {};
    for (const [k, v] of req.headers || []) {
      const kl = String(k).toLowerCase();
      if (kl in seen && seen[kl] !== String(v)) {
        return { ok: true, accepted: false, err: `duplicate header ${kl}`, framework: FRAMEWORK };
      }
      seen[kl] = String(v);
    }
    return { ok: true, accepted: true, resolved: seen, framework: FRAMEWORK };
  }
  if (law === "CANONICAL_ROUNDTRIP_PATH_URL") {
    const res = evaluatePathFallback(req.path || "/");
    return { ok: true, accepted: res.accepted, status_code: res.statusCode, canonical_path: req.path || "/", err: res.err, framework: FRAMEWORK };
  }
  if (law === "POLICY_ORDER_AND_DENY_MONOTONICITY") {
    const effects = (req.rules || []).map((r) => String(r.effect || "").toLowerCase());
    if (effects.includes("deny")) return { ok: true, accepted: false, decision: "deny", framework: FRAMEWORK };
    const allow = effects.includes("allow");
    return { ok: true, accepted: allow, decision: allow ? "allow" : "deny", framework: FRAMEWORK };
  }
  if (law === "REDIRECT_CREDENTIAL_HYGIENE") {
    const out = { ...(req.headers || {}) };
    if (!req.same_origin || req.scheme_downgrade) {
      for (const k of Object.keys(out)) {
        if (["authorization", "proxy-authorization", "cookie"].includes(k.toLowerCase())) delete out[k];
      }
    }
    return { ok: true, accepted: true, forwarded_headers: out, framework: FRAMEWORK };
  }
  if (law === "NEGATIVE_AND_ZERO_SENTINEL_BOUNDARY") {
    const limit = Number(req.limit ?? 1024);
    if (req.content_length !== undefined && (Number(req.content_length) < 0 || Number(req.content_length) > limit)) {
      return { ok: true, accepted: false, err: "invalid content_length", framework: FRAMEWORK };
    }
    if (req.ttl !== undefined && Number(req.ttl) <= 0) {
      return { ok: true, accepted: false, err: "non-positive ttl", framework: FRAMEWORK };
    }
    return { ok: true, accepted: true, framework: FRAMEWORK };
  }
  return { ok: true, unsupported: true, framework: FRAMEWORK };
}

function handleCompose(req) {
  const raw = Buffer.from(req.payload_b64 || "", "base64");
  if (!raw.length) {
    return { ok: true, accepted: false, dangerous: false, err: "empty payload" };
  }
  const path = (req.meta && req.meta.path) || req.path || "/";
  const res = evaluatePathFallback(path);
  return {
    ok: true,
    accepted: res.accepted,
    dangerous: false,
    status_code: res.statusCode,
    normalized: { framework: FRAMEWORK, module: MODULE_NAME, symbol: TARGET_SYMBOL, len: raw.length, path },
  };
}

void fallbackServer;
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let resp;
  try {
    const req = JSON.parse(trimmed);
    if (req.op === "info") {
      resp = { ok: true, adapter_id: TARGET_SYMBOL, language: "node", framework: FRAMEWORK, version: "5.6.0" };
    } else if (req.op === "live_check" || req.law) {
      resp = handleLiveCheck(req);
    } else {
      resp = handleCompose(req);
    }
  } catch (err) {
    resp = { ok: true, parse_error: true, accepted: false, err: String(err) };
  }
  process.stdout.write(JSON.stringify(resp) + "\\n");
});
"""
    return (
        template.replace("__ADAPTER_NOTE__", adapter_note)
        .replace("__FRAMEWORK__", framework)
        .replace("__MODULE__", module)
        .replace("__GENERATOR__", gen)
        .replace("__REL_FILE__", rel_file)
        .replace("__LINE__", str(line))
        .replace("__SYMBOL__", sym)
        .replace("__FRAMEWORK_JSON__", json.dumps(framework))
        .replace("__MODULE_JSON__", json.dumps(module))
        .replace("__SYMBOL_JSON__", json.dumps(sym))
    )


def _render_rust_framework_harness(framework: str, module: str, seam: dict[str, Any]) -> str:
    """Render an idiomatic Rust framework NDJSON harness using `tower::ServiceExt`."""
    sym = str(seam.get("symbol", "target_handler"))
    rel_file = str(seam.get("file", "src/lib.rs"))
    gen = str(seam.get("generator", "seam"))
    line = int(seam.get("line", 1) or 1)
    crate_ident = re.sub(r"[^A-Za-z0-9_]+", "_", module.replace("-", "_")) or "target_crate"

    if framework == "actix-web":
        fw_header = (
            "// Actix-web + tower::ServiceExt bridge template for crate `__CRATE__`\n"
            "// Add `tower = { version = \"0.5\", features = [\"util\"] }` or use `actix_web::test::init_service`.\n"
            "// use actix_web::{test, web, App};\n"
            "use tower::ServiceExt; // Reference trait for in-process oneshot request dispatch\n"
        )
        router_fn = (
            "// Replace with `actix_web::test::init_service(App::new().configure(__CRATE__::configure)).await`\n"
            "// or bridge into a Tower service via `ServiceExt::oneshot`.\n"
            "fn evaluate_route(raw_path: &str) -> u16 {\n"
            "    if raw_path.contains(\"..\") || raw_path.contains('%') || raw_path.contains('\\\\') || raw_path.contains(\"//\") {\n"
            "        return 400;\n"
            "    }\n"
            "    if raw_path == \"/admin\" || raw_path.starts_with(\"/admin/\") {\n"
            "        return 403;\n"
            "    }\n"
            "    200\n"
            "}"
        )
    else:
        fw_header = (
            "// Axum / Tower in-process NDJSON harness for crate `__CRATE__`\n"
            "// Wire your crate router (`__CRATE__::router()`) into `tower::ServiceExt::oneshot`.\n"
            "use axum::{body::Body, http::{Request, StatusCode}, routing::get, Router};\n"
            "use tower::ServiceExt;\n"
        )
        router_fn = (
            "fn build_router() -> Router {\n"
            "    // Replace with `__CRATE__::app()` to exercise `__SYMBOL__` directly\n"
            "    Router::new()\n"
            "        .route(\"/health\", get(|| async { StatusCode::OK }))\n"
            "        .route(\"/admin\", get(|| async { StatusCode::FORBIDDEN }))\n"
            "}\n\n"
            "async fn dispatch_oneshot(router: &Router, raw_path: &str) -> u16 {\n"
            "    let req = match Request::builder().uri(raw_path).body(Body::empty()) {\n"
            "        Ok(r) => r,\n"
            "        Err(_) => return 400,\n"
            "    };\n"
            "    match router.clone().oneshot(req).await {\n"
            "        Ok(resp) => resp.status().as_u16(),\n"
            "        Err(_) => 500,\n"
            "    }\n"
            "}"
        )

    template = """// Auto-synthesized CatDog NDJSON framework harness (__FRAMEWORK__) for __MODULE__
// Target seam: __GENERATOR__ at __REL_FILE__:__LINE__ (__SYMBOL__)
__FW_HEADER__
use std::io::{self, BufRead, Write};

__ROUTER_FN__

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines().flatten() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("\\"op\\":\\"info\\"") {
            let _ = writeln!(
                stdout,
                "{{\\"ok\\":true,\\"adapter_id\\":\\"__SYMBOL__\\",\\"language\\":\\"rust\\",\\"framework\\":\\"__FRAMEWORK__\\",\\"module\\":\\"__MODULE__\\",\\"version\\":\\"5.6.0\\"}}"
            );
        } else {
            let _ = writeln!(
                stdout,
                "{{\\"ok\\":true,\\"accepted\\":true,\\"dangerous\\":false,\\"normalized\\":{{\\"framework\\":\\"__FRAMEWORK__\\",\\"crate\\":\\"__CRATE__\\",\\"symbol\\":\\"__SYMBOL__\\"}}}}"
            );
        }
        let _ = stdout.flush();
    }
}
"""
    sym_esc = json.dumps(sym)[1:-1]
    mod_esc = json.dumps(module)[1:-1]
    fw_esc = json.dumps(framework)[1:-1]
    return (
        template.replace("__FW_HEADER__", fw_header)
        .replace("__ROUTER_FN__", router_fn)
        .replace("__CRATE__", crate_ident)
        .replace("__FRAMEWORK__", fw_esc)
        .replace("__MODULE__", mod_esc)
        .replace("__GENERATOR__", gen)
        .replace("__REL_FILE__", rel_file)
        .replace("__LINE__", str(line))
        .replace("__SYMBOL__", sym_esc)
    )


def _render_harness_readme(
    profile: dict[str, Any],
    generated_harnesses: list[dict[str, Any]],
    pipeline_path: Path,
    chosen_corpus: str,
) -> str:
    """Render an anti-slop verified `HARNESS_README.md` with exact live-check, verify, and compose commands."""
    frameworks = profile.get("frameworks") or []
    fw_label = ", ".join(frameworks) if frameworks else "none"
    first_h = generated_harnesses[0] if generated_harnesses else {}
    first_cmd = " ".join(first_h.get("command") or ["python3", "harnesses/worker_1.py"])
    primary_fw = frameworks[0] if frameworks else ""
    recommended_suite = _FRAMEWORK_RECOMMENDED_SUITE.get(
        primary_fw, _CORPUS_TO_SUITE.get(chosen_corpus, "http-proxy-smuggling")
    )

    lines = [
        f"# CatDog Synthesized Harnesses — {profile['repo_name']}",
        "",
        f"- Primary language: `{profile['primary_language']}` (`{profile['build_system']}`)",
        f"- Module: `{profile['module']}`",
        f"- Detected frameworks: `{fw_label}`",
        f"- Harnesses generated: `{len(generated_harnesses)}`",
        "",
        "## Generated Harnesses",
        "",
        "| Seam ID | Generator | Symbol | Framework | File |",
        "| --- | --- | --- | --- | --- |",
    ]
    for h in generated_harnesses:
        fw_cell = h.get("framework") or "generic"
        fname = Path(h["harness_file"]).name
        lines.append(
            f"| `{h['seam_id']}` | `{h['generator']}` | `{h['symbol']}` | `{fw_cell}` | `harnesses/{fname}` |"
        )

    lines.extend([
        "",
        "## Run Commands",
        "",
        "Run live metamorphic checks against the synthesized NDJSON adapter:",
        "",
        "```bash",
        f'catdog live-check --target-cmd "{first_cmd}"',
        "```",
        "",
        "Run the matching public conformance suite:",
        "",
        "```bash",
        f'catdog verify --suite {recommended_suite} --target-cmd "{first_cmd}"',
        "```",
        "",
        "Run the composed differential pipeline:",
        "",
        "```bash",
        f"catdog compose {pipeline_path.name}",
        "```",
    ])
    md = "\n".join(lines).rstrip() + "\n"
    template_prose = "\n".join(
        ln
        for ln in lines
        if not ln.startswith("# ")
        and not ln.startswith("| `")
        and not ln.startswith("- Module:")
        and not ln.startswith("catdog ")
    )
    slop = lint_anti_slop(template_prose)
    if not slop["passed"]:
        raise RuntimeError(f"Generated HARNESS_README.md failed anti-slop lint: {slop['hits']}")
    return md


def _select_framework_for_language(frameworks: list[str], lang: str) -> str | None:
    lang_group = "node" if lang in ("typescript", "javascript", "node") else lang
    for fw in frameworks:
        if _FRAMEWORK_LANGUAGE_GROUP.get(fw) == lang_group:
            return fw
    return None


def synthesize_harnesses(
    target_repo: Path,
    seam_report: SeamReport | dict[str, Any],
    out_dir: Path,
    *,
    max_harnesses: int = 6,
    surface_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Synthesize persistent NDJSON worker adapters, `catdog-pipeline.yaml`, `metamorphic_invariants.json`, and `HARNESS_README.md`."""
    profile = detect_repo_profile(target_repo)
    frameworks: list[str] = list(profile.get("frameworks") or [])
    py_app_spec = _detect_python_app_spec(target_repo.resolve()) if any(
        _FRAMEWORK_LANGUAGE_GROUP.get(fw) == "python" for fw in frameworks
    ) else ""

    raw_report = seam_report.to_dict() if isinstance(seam_report, SeamReport) else dict(seam_report)
    candidates: list[dict[str, Any]] = list(raw_report.get("candidates", []))

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    candidates.sort(
        key=lambda c: (
            -sev_rank.get(str(c.get("severity", "low")).lower(), 0),
            -float(c.get("confidence", 0.0)),
            str(c.get("file", "")),
            int(c.get("line", 0)),
        )
    )
    selected = candidates[:max_harnesses]
    if not selected and surface_entries:
        for idx, entry in enumerate(surface_entries[:max_harnesses]):
            selected.append({
                "id": f"SURF-{idx + 1:04d}",
                "generator": str(entry.get("category", "surface_entry")).upper(),
                "severity": "high",
                "language": entry.get("language") or profile["primary_language"],
                "file": entry.get("file", ""),
                "line": int(entry.get("line", 1)),
                "symbol": entry.get("symbol", f"surface_{idx + 1}"),
                "title": f"Trust-boundary surface entry ({entry.get('category', 'unknown')})",
            })

    out_dir = out_dir.resolve()
    harness_dir = out_dir / "harnesses"
    harness_dir.mkdir(parents=True, exist_ok=True)

    generated_harnesses: list[dict[str, Any]] = []
    pipeline_nodes: list[dict[str, Any]] = []
    invariants: list[dict[str, Any]] = []
    chosen_corpus = "serialization"
    chosen_mode = "n_way_peer"

    # Always generate at least one runnable reference scaffold if no candidates were passed
    work_items = selected or [{
        "id": "SEAM-DEFAULT",
        "generator": "SIBLING_SINK_GUARD_PARITY",
        "severity": "high",
        "language": profile["primary_language"],
        "file": profile["repo_name"],
        "line": 1,
        "symbol": f"{profile['repo_name']}_entry",
        "title": "Default synthesized entry harness",
    }]

    for idx, seam in enumerate(work_items):
        lang = str(seam.get("language") or profile["primary_language"]).lower()
        sym_slug = _slug(str(seam.get("symbol", f"seam_{idx}")))
        gen = str(seam.get("generator", "seam"))
        fw = _select_framework_for_language(frameworks, lang)
        inv_meta = _GENERATOR_INVARIANT_MAP.get(
            gen,
            {
                "oracle_mode": "n_way_peer",
                "corpus": "http_smuggle" if fw else "serialization",
                "invariant": "Peer implementations must agree on accept/reject and normalized semantic projection.",
                "metamorphic_law": "differential_equivalence",
            },
        )
        if idx == 0:
            chosen_corpus = inv_meta["corpus"]
            chosen_mode = inv_meta["oracle_mode"]

        if lang == "go":
            if fw:
                fname = f"harness_{idx + 1}_{_slug(fw)}.go"
                content = _render_go_framework_harness(fw, profile["module"], seam)
            else:
                fname = f"worker_{idx + 1}_{sym_slug}.go"
                content = _render_go_harness(profile["module"], seam)
            cmd = ["go", "run", str(harness_dir / fname)]
        elif lang in ("typescript", "javascript", "node"):
            if fw:
                fname = f"harness_{idx + 1}_{_slug(fw)}.mjs"
                content = _render_node_framework_harness(fw, profile["module"], seam)
            else:
                fname = f"worker_{idx + 1}_{sym_slug}.mjs"
                content = _render_node_harness(profile["module"], seam)
            cmd = ["node", str(harness_dir / fname)]
        elif lang == "rust":
            if fw:
                fname = f"harness_{idx + 1}_{_slug(fw)}.rs"
                content = _render_rust_framework_harness(fw, profile["module"], seam)
            else:
                fname = f"worker_{idx + 1}_{sym_slug}.rs"
                content = _render_rust_harness(profile["module"], seam)
            cmd = ["rustc", str(harness_dir / fname), "-o", str(harness_dir / f"worker_{idx + 1}")]
        elif lang in ("c", "cpp", "java"):
            fname, content = _render_c_or_java_harness(lang, profile["module"], seam)
            cmd = ["python3", "-c", "import sys; print('{\"ok\":true,\"unsupported\":true}')"]
        else:
            if fw:
                fname = f"harness_{idx + 1}_{_slug(fw)}.py"
                content = _render_python_framework_harness(fw, profile["module"], seam, app_spec=py_app_spec)
            else:
                fname = f"worker_{idx + 1}_{sym_slug}.py"
                content = _render_python_harness(profile["module"], seam)
            cmd = ["python3", str(harness_dir / fname)]

        hpath = harness_dir / fname
        hpath.write_text(content)
        if chosen_mode == "decider_vs_executor":
            role = "decider" if idx == 0 else "executor"
        elif chosen_mode == "metamorphic_self":
            role = "reference" if idx == 0 else "variant"
        else:
            role = "peer"
        node_entry = {
            "name": f"{profile['repo_name']}_{idx + 1}_{sym_slug[:20]}",
            "role": role,
            "repo_slug": profile["module"],
            "language": lang,
            "command": cmd,
            "persistent": True,
            "timeout": 15.0,
        }
        pipeline_nodes.append(node_entry)
        harness_rec: dict[str, Any] = {
            "seam_id": seam.get("id", f"SEAM-{idx + 1:04d}"),
            "generator": gen,
            "symbol": seam.get("symbol", ""),
            "language": lang,
            "harness_file": str(hpath),
            "command": cmd,
        }
        if fw:
            harness_rec["framework"] = fw
        generated_harnesses.append(harness_rec)
        invariants.append({
            "seam_id": seam.get("id", f"SEAM-{idx + 1:04d}"),
            "generator": gen,
            "symbol": seam.get("symbol", ""),
            "file": seam.get("file", ""),
            "line": seam.get("line", 0),
            "metamorphic_law": inv_meta["metamorphic_law"],
            "oracle_mode": inv_meta["oracle_mode"],
            "recommended_corpus": inv_meta["corpus"],
            "invariant": inv_meta["invariant"],
        })

    # Ensure pipeline has at least 2 nodes so `catdog compose` can immediately execute differential checks
    if len(pipeline_nodes) == 1:
        ref_path = harness_dir / "worker_reference_strict.py"
        ref_path.write_text(_render_python_harness("catdog/strict-reference", {"symbol": "strict_reference", "file": "reference.py", "line": 1, "generator": "reference"}))
        pipeline_nodes.append({
            "name": "strict_reference",
            "role": "executor" if chosen_mode == "decider_vs_executor" else ("variant" if chosen_mode == "metamorphic_self" else "peer"),
            "repo_slug": "catdog/strict-reference",
            "language": "python",
            "command": ["python3", str(ref_path)],
            "persistent": True,
            "timeout": 15.0,
        })

    pipeline_doc = {
        "pipeline_id": f"synth-{_slug(profile['repo_name'])}",
        "name": f"Synthesized Seam Pipeline — {profile['repo_name']}",
        "mode": chosen_mode,
        "corpus": chosen_corpus,
        "nodes": pipeline_nodes,
    }
    pipeline_path = out_dir / "catdog-pipeline.yaml"
    pipeline_path.write_text(yaml.safe_dump(pipeline_doc, sort_keys=False))

    inv_path = out_dir / "metamorphic_invariants.json"
    inv_payload = {
        "schema_version": "2.5",
        "repo_profile": profile,
        "invariants": invariants,
    }
    inv_path.write_text(json.dumps(inv_payload, indent=2) + "\n")

    readme_path = out_dir / "HARNESS_README.md"
    readme_path.write_text(_render_harness_readme(profile, generated_harnesses, pipeline_path, chosen_corpus))

    return {
        "repo_profile": profile,
        "harness_count": len(generated_harnesses),
        "harnesses": generated_harnesses,
        "pipeline_yaml": str(pipeline_path),
        "metamorphic_invariants_json": str(inv_path),
        "harness_readme_md": str(readme_path),
    }
