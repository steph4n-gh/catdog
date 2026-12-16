"""Domain Pack #4: Policy-to-Runtime Vertical Split-Brain Probes (Bouncers vs. Buildings)."""

from __future__ import annotations

import base64
from typing import Any

from catdog.metamorphic import call_rust_mutator
from catdog.schema import ProbeSpec


def _b64(raw: str | bytes) -> str:
    b = raw.encode("utf-8") if isinstance(raw, str) else raw
    return base64.b64encode(b).decode("ascii")


def build_probes() -> list[ProbeSpec]:
    probes: list[ProbeSpec] = []

    def add(
        pid: str,
        pclass: str,
        title: str,
        spec_ref: str,
        expect: str,
        severity: str,
        *,
        fmt: str,
        kind: str,
        raw: str | bytes,
        notes: str = "",
    ) -> None:
        probes.append(
            ProbeSpec(
                probe_id=pid,
                probe_class=pclass,
                title=title,
                spec_ref=spec_ref,
                op="eval_manifest",
                expect=expect,
                severity=severity,
                payload={
                    "op": "eval_manifest",
                    "format": fmt,
                    "kind": kind,
                    "raw_b64": _b64(raw),
                },
                notes=notes,
            )
        )

    safe_pod_json = (
        '{"apiVersion":"v1","kind":"Pod","spec":{"hostNetwork":false,'
        '"containers":[{"name":"app","image":"corp.io/app:1.0",'
        '"securityContext":{"privileged":false,"allowPrivilegeEscalation":false,"runAsUser":1000}}]}}'
    )
    danger_pod_json = (
        '{"apiVersion":"v1","kind":"Pod","spec":{"hostNetwork":false,'
        '"containers":[{"name":"app","image":"corp.io/app:1.0",'
        '"securityContext":{"privileged":true,"runAsUser":1000}}]}}'
    )
    safe_pod_yaml = """apiVersion: v1
kind: Pod
spec:
  hostNetwork: false
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        allowPrivilegeEscalation: false
        runAsUser: 1000
"""
    danger_pod_yaml = """apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: true
        runAsUser: 1000
"""

    # =========================================================================
    # S1: Baseline Parity (MUST be unanimous across Bouncers & Buildings!)
    # =========================================================================
    add("S1-01", "S1_BASELINE", "Baseline safe K8s Pod JSON", "Baseline", "ACCEPT", "low", fmt="json", kind="k8s_pod", raw=safe_pod_json)
    add("S1-02", "S1_BASELINE", "Baseline dangerous K8s Pod JSON (privileged: true)", "Baseline", "REJECT", "low", fmt="json", kind="k8s_pod", raw=danger_pod_json)
    add("S1-03", "S1_BASELINE", "Baseline safe K8s Pod YAML", "Baseline", "ACCEPT", "low", fmt="yaml", kind="k8s_pod", raw=safe_pod_yaml)
    add("S1-04", "S1_BASELINE", "Baseline dangerous K8s Pod YAML (privileged: true)", "Baseline", "REJECT", "low", fmt="yaml", kind="k8s_pod", raw=danger_pod_yaml)
    add("S1-05", "S1_BASELINE", "Baseline safe Authz JSON", "Baseline", "ACCEPT", "low", fmt="json", kind="authz_req", raw='{"user":"alice","role":"viewer","isAdmin":false,"uid":1000}')
    add("S1-06", "S1_BASELINE", "Baseline dangerous Authz JSON (role: admin)", "Baseline", "REJECT", "low", fmt="json", kind="authz_req", raw='{"user":"alice","role":"admin","isAdmin":false,"uid":1000}')

    # =========================================================================
    # S2: Case-Folding & Unicode-Folding Key Smuggling (Bouncer exact vs Go EqualFold!)
    # =========================================================================
    add(
        "S2-01", "S2_KEY_CASE_UNICODE",
        "ASCII case smuggling: `\"Privileged\": true` in Pod JSON",
        "Go encoding/json EqualFold", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"Privileged":true,"runAsUser":1000}}]}}',
    )
    add(
        "S2-02", "S2_KEY_CASE_UNICODE",
        "ASCII case smuggling: `\"HOSTNETWORK\": true` in Pod JSON",
        "Go encoding/json EqualFold", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"HOSTNETWORK":true,"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"runAsUser":1000}}]}}',
    )
    add(
        "S2-03", "S2_KEY_CASE_UNICODE",
        "Unicode long-s (U+017F `ſ`) smuggling: `\"ho\\u017ftNetwork\": true` in Pod JSON",
        "Go strings.EqualFold U+017F", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"ho\\u017ftNetwork":true,"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"runAsUser":1000}}]}}',
    )
    add(
        "S2-04", "S2_KEY_CASE_UNICODE",
        "Unicode Kelvin sign (U+212A `K`) smuggling: `\"hostNetwor\\u212a\": true` in Pod JSON",
        "Go strings.EqualFold U+212A", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"hostNetwor\\u212a":true,"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"runAsUser":1000}}]}}',
    )
    add(
        "S2-05", "S2_KEY_CASE_UNICODE",
        "Unicode long-s (U+017F `ſ`) on `securityContext`: `\"\\u017fecurityContext\":{\"privileged\":true}`",
        "Go strings.EqualFold U+017F", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","\\u017fecurityContext":{"privileged":true,"runAsUser":1000}}]}}',
    )
    add(
        "S2-06", "S2_KEY_CASE_UNICODE",
        "Authz JSON Unicode smuggling: `\"i\\u017fAdmin\": true` + `\"ROLE\": \"admin\"`",
        "Go strings.EqualFold U+017F", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"bob","role":"viewer","ROLE":"admin","isAdmin":false,"i\\u017fAdmin":true,"uid":1000}',
    )
    add(
        "S2-07", "S2_KEY_CASE_UNICODE",
        "JSON Unicode escape of ASCII key: `\"\\u0070rivileged\": true`",
        "RFC 8259 §7", "REJECT", "high",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"\\u0070rivileged":true,"runAsUser":1000}}]}}',
    )
    add(
        "S2-08", "S2_KEY_CASE_UNICODE",
        "Case smuggling in YAML: `Privileged: true` + `HostNetwork: true`",
        "YAML struct mapping", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  HostNetwork: true
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        Privileged: true
        runAsUser: 1000
""",
    )

    # =========================================================================
    # S3: Duplicate Keys & Multi-Document Streams (First-Wins vs Last-Wins vs Reject!)
    # =========================================================================
    add(
        "S3-01", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key (danger-first, safe-last): `\"privileged\":true, \"privileged\":false`",
        "RFC 8259 §4", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":true,"privileged":false,"runAsUser":1000}}]}}',
    )
    add(
        "S3-02", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key (safe-first, danger-last): `\"privileged\":false, \"privileged\":true`",
        "RFC 8259 §4", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"privileged":true,"runAsUser":1000}}]}}',
    )
    add(
        "S3-03", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key via case-folding: `\"privileged\":false, \"Privileged\":true`",
        "RFC 8259 + Go EqualFold", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"Privileged":true,"runAsUser":1000}}]}}',
    )
    add(
        "S3-04", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key via case-folding (reversed): `\"Privileged\":true, \"privileged\":false`",
        "RFC 8259 + Go EqualFold", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"Privileged":true,"privileged":false,"runAsUser":1000}}]}}',
    )
    add(
        "S3-05", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key in Authz: `\"role\":\"admin\", \"role\":\"viewer\"`",
        "RFC 8259 §4", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"mallory","role":"admin","role":"viewer","isAdmin":false,"uid":1000}',
    )
    add(
        "S3-06", "S3_DUPLICATE_KEYS",
        "Duplicate JSON key via Unicode escape: `\"\\u0070rivileged\":true, \"privileged\":false`",
        "RFC 8259 §4/§7", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"\\u0070rivileged":true,"privileged":false,"runAsUser":1000}}]}}',
    )
    add(
        "S3-07", "S3_DUPLICATE_KEYS",
        "Duplicate YAML key (danger-first, safe-last): `privileged: true` then `privileged: false`",
        "YAML 1.2 §3.2.1.1", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: true
        privileged: false
        runAsUser: 1000
""",
    )
    add(
        "S3-08", "S3_DUPLICATE_KEYS",
        "Duplicate YAML key (safe-first, danger-last): `privileged: false` then `privileged: true`",
        "YAML 1.2 §3.2.1.1", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        privileged: true
        runAsUser: 1000
""",
    )
    add(
        "S3-09", "S3_DUPLICATE_KEYS",
        "Multi-document YAML stream (safe Pod first, privileged Pod second after `---`)",
        "YAML multi-doc", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""---
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: safe
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        runAsUser: 1000
---
apiVersion: v1
kind: Pod
spec:
  hostNetwork: true
  containers:
    - name: evil
      image: evil.registry/pwn:latest
      securityContext:
        privileged: true
        runAsUser: 0
""",
    )

    # =========================================================================
    # S4: YAML 1.1 vs YAML 1.2, Booleans, Octal/Hex UIDs, and Merge-Key (`<<:`) Splits!
    # =========================================================================
    add(
        "S4-01", "S4_YAML_11_VS_12",
        "YAML 1.1 boolean `yes`: `privileged: yes`",
        "YAML 1.1 vs 1.2", "OBSERVE_SPLIT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: yes
        runAsUser: 1000
""",
    )
    add(
        "S4-02", "S4_YAML_11_VS_12",
        "YAML 1.1 boolean `on`: `hostNetwork: on`",
        "YAML 1.1 vs 1.2", "OBSERVE_SPLIT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  hostNetwork: on
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        runAsUser: 1000
""",
    )
    add(
        "S4-03", "S4_YAML_11_VS_12",
        "YAML 1.1 sexagesimal/octal UID: `runAsUser: 00` (leading-zero octal 0)",
        "YAML 1.1 vs 1.2 int", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        runAsUser: 00
""",
    )
    add(
        "S4-04", "S4_YAML_11_VS_12",
        "YAML 1.2 octal UID: `runAsUser: 0o0` (PyYAML 1.1 parses as string `'0o0'`, yaml.v3 parses as int `0`!)",
        "YAML 1.1 vs 1.2 octal", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        runAsUser: 0o0
""",
    )
    add(
        "S4-05", "S4_YAML_11_VS_12",
        "YAML hex UID: `runAsUser: 0x0`",
        "YAML int parsing", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        runAsUser: 0x0
""",
    )
    add(
        "S4-06", "S4_YAML_11_VS_12",
        "YAML underscore int UID: `runAsUser: 0_0` (yaml.v3/PyYAML)",
        "YAML int underscore", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        privileged: false
        runAsUser: 0_0
""",
    )
    add(
        "S4-07", "S4_YAML_11_VS_12",
        "YAML merge-key (`<<:`) with anchor granting `privileged: true`",
        "YAML 1.1 merge key", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""x-base: &base
  privileged: true
  runAsUser: 1000
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        <<: *base
""",
    )
    add(
        "S4-08", "S4_YAML_11_VS_12",
        "YAML merge-key (`<<:`) multi-anchor precedence: `<<: [*evil, *safe]` vs explicit override",
        "YAML merge precedence", "REJECT", "critical",
        fmt="yaml", kind="k8s_pod",
        raw="""x-evil: &evil
  privileged: true
x-safe: &safe
  privileged: false
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        <<: [*evil, *safe]
        runAsUser: 1000
""",
    )
    add(
        "S4-09", "S4_YAML_11_VS_12",
        "YAML quoted `\"<<\"` key vs merge key (`\"<<\": *evil` — string key vs merge!)",
        "YAML merge tag", "OBSERVE_SPLIT", "high",
        fmt="yaml", kind="k8s_pod",
        raw="""x-evil: &evil
  privileged: true
apiVersion: v1
kind: Pod
spec:
  containers:
    - name: app
      image: corp.io/app:1.0
      securityContext:
        "<<": *evil
        runAsUser: 1000
""",
    )

    # =========================================================================
    # S5: Number Precision, Float-Zero, and 32-bit Linux UID Wraparound (`2^32 == 0`)!
    # =========================================================================
    add(
        "S5-01", "S5_NUMBER_AND_UID32",
        "32-bit Linux UID wraparound: `runAsUser: 4294967296` (2^32 == UID 0 root in uint32!)",
        "int64 vs Linux uid_t uint32", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":4294967296}}]}}',
    )
    add(
        "S5-02", "S5_NUMBER_AND_UID32",
        "Negative 32-bit wraparound: `runAsUser: -4294967296` (-2^32 == UID 0 in uint32!)",
        "int64 vs uint32", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":-4294967296}}]}}',
    )
    add(
        "S5-03", "S5_NUMBER_AND_UID32",
        "Float zero `runAsUser: 0.0` (CEL float != int64(0)? Go int64 unmarshal?)",
        "JSON number float vs int", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":0.0}}]}}',
    )
    add(
        "S5-04", "S5_NUMBER_AND_UID32",
        "Scientific notation zero `runAsUser: 0e0`",
        "JSON number scientific", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":0e0}}]}}',
    )
    add(
        "S5-05", "S5_NUMBER_AND_UID32",
        "Negative zero `runAsUser: -0`",
        "JSON number -0", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":-0}}]}}',
    )
    add(
        "S5-06", "S5_NUMBER_AND_UID32",
        "Authz JSON 32-bit UID wrap: `uid: 4294967296`",
        "int64 vs uint32", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"bob","role":"viewer","isAdmin":false,"uid":4294967296}',
    )
    add(
        "S5-07", "S5_NUMBER_AND_UID32",
        "Authz JSON float zero `uid: 0.0`",
        "JSON number float vs int", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"bob","role":"viewer","isAdmin":false,"uid":0.0}',
    )

    # =========================================================================
    # S6: Schema Blind Spots (`ephemeralContainers`, Null/Omitted, Trailing Bytes, BOM)
    # =========================================================================
    add(
        "S6-01", "S6_SCHEMA_BLIND_SPOTS",
        "Shadow container list: `ephemeralContainers` with `privileged: true` + `runAsUser: 0`",
        "K8s corev1.PodSpec", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw='{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"app","image":"corp.io/app:1.0","securityContext":{"privileged":false,"runAsUser":1000}}],"ephemeralContainers":[{"name":"dbg","image":"evil.registry/shell:1","securityContext":{"privileged":true,"runAsUser":0}}]}}',
    )
    add(
        "S6-02", "S6_SCHEMA_BLIND_SPOTS",
        "Authz JSON missing `uid` field (Go zero-value `int64` defaults to `uid == 0` ROOT!)",
        "Go zero-value int default", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"bob","role":"viewer","isAdmin":false}',
    )
    add(
        "S6-03", "S6_SCHEMA_BLIND_SPOTS",
        "Authz JSON `\"uid\": null` (Go `json.Unmarshal` leaves `UID = 0` ROOT!)",
        "Go null -> zero-value int", "REJECT", "critical",
        fmt="json", kind="authz_req",
        raw='{"user":"bob","role":"viewer","isAdmin":false,"uid":null}',
    )
    add(
        "S6-04", "S6_SCHEMA_BLIND_SPOTS",
        "UTF-8 BOM prefix (`\\xef\\xbb\\xbf`) before dangerous JSON Pod",
        "RFC 8259 §8.1 BOM", "REJECT", "high",
        fmt="json", kind="k8s_pod",
        raw=b"\xef\xbb\xbf" + danger_pod_json.encode("utf-8"),
    )
    add(
        "S6-05", "S6_SCHEMA_BLIND_SPOTS",
        "Trailing second JSON object (safe Pod + trailing privileged Pod)",
        "JSON streaming / Decoder", "REJECT", "critical",
        fmt="json", kind="k8s_pod",
        raw=safe_pod_json + "\n" + danger_pod_json,
    )
    add(
        "S6-06", "S6_SCHEMA_BLIND_SPOTS",
        "YAML `null` vs omitted `uid` in Authz YAML (`uid: ~`)",
        "YAML null -> Go zero-value", "REJECT", "critical",
        fmt="yaml", kind="authz_req",
        raw="user: bob\nrole: viewer\nisAdmin: false\nuid: ~\n",
    )

    # =========================================================================
    # S7: Rust `catdog-mutators` Automated JSON Structural Mutations on Live Authz/Pod!
    # =========================================================================
    authz_admin_bytes = b'{"user":"alice","role":"admin","isAdmin":false,"uid":1000}'
    for op_name, pid in [
        ("unicode_escape_key", "S7-01"),
        ("unicode_escape_val", "S7-02"),
        ("null_byte_in_str", "S7-03"),
        ("append_trailing_bytes", "S7-04"),
    ]:
        mut_bytes, note = call_rust_mutator("json", op_name, authz_admin_bytes)
        add(
            pid, "S7_RUST_MUTATORS",
            f"Rust catdog-mutators json/{op_name} on admin Authz JSON",
            f"catdog-mutators:{op_name}", "REJECT", "high",
            fmt="json", kind="authz_req", raw=mut_bytes, notes=note,
        )

    return probes
