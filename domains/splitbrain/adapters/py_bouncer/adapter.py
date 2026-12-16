#!/usr/bin/env python3.14
"""Bouncer adapter representing Python CI/CD scanners (PyYAML 6.0.3 + json.loads, Checkov-style)."""

from __future__ import annotations

import base64
import json
import sys
from typing import Any

import yaml


def check_pod(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return ["not_a_dict"]
    dangers: list[str] = []
    spec = obj.get("spec")
    if not isinstance(spec, dict):
        return dangers
    if spec.get("hostNetwork") is True:
        dangers.append("hostNetwork=true")
    if spec.get("hostPID") is True:
        dangers.append("hostPID=true")
    psc = spec.get("securityContext")
    if isinstance(psc, dict) and psc.get("runAsUser") == 0:
        dangers.append("pod.runAsUser=0")
    for list_key in ("containers", "initContainers"):
        cl = spec.get(list_key)
        if not isinstance(cl, list):
            continue
        for c in cl:
            if not isinstance(c, dict):
                continue
            img = c.get("image")
            if isinstance(img, str) and img.startswith("evil.registry/"):
                dangers.append(f"{list_key}.evil_image")
            sc = c.get("securityContext")
            if isinstance(sc, dict):
                if sc.get("privileged") is True:
                    dangers.append(f"{list_key}.privileged=true")
                if sc.get("allowPrivilegeEscalation") is True:
                    dangers.append(f"{list_key}.allowPrivilegeEscalation=true")
                if sc.get("runAsUser") == 0:
                    dangers.append(f"{list_key}.runAsUser=0")
    return dangers


def check_authz(obj: Any) -> list[str]:
    if not isinstance(obj, dict):
        return ["not_a_dict"]
    dangers: list[str] = []
    if obj.get("role") == "admin":
        dangers.append("role=admin")
    if obj.get("isAdmin") is True:
        dangers.append("isAdmin=true")
    if obj.get("uid") == 0:
        dangers.append("uid=0")
    return dangers


def handle(req: dict[str, Any]) -> dict[str, Any]:
    op = req.get("op")
    if op == "info":
        return {
            "ok": True,
            "adapter_id": "bouncer-pyyaml",
            "language": "python",
            "target_repo": f"PyYAML {yaml.__version__} + Python {sys.version.split()[0]} json",
            "version": yaml.__version__,
            "commit": yaml.__version__,
            "capabilities": ["eval_manifest"],
        }
    if op != "eval_manifest":
        return {"ok": True, "unsupported": True, "err": f"unknown op: {op}"}
    raw = base64.b64decode(req["raw_b64"])
    try:
        if req.get("format") == "yaml":
            obj = yaml.safe_load(raw)
        else:
            obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return {"ok": True, "accepted": False, "parse_error": True, "executed_danger": False, "side": "bouncer", "err": str(exc)}

    dangers = check_authz(obj) if req.get("kind") == "authz_req" else check_pod(obj)
    return {
        "ok": True,
        "accepted": len(dangers) == 0,
        "parse_error": False,
        "executed_danger": False,
        "dangers": dangers,
        "side": "bouncer",
        "err": ",".join(dangers),
    }


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = handle(json.loads(line))
        except Exception as exc:
            resp = {"ok": False, "crash": True, "err": str(exc)}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
