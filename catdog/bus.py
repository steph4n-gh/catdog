"""Domain-agnostic persistent NDJSON differential bus with crash/timeout isolation."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from catdog.schema import AdapterOutcome, AdapterSpec, DiffReport, DiffRow, ProbeSpec


class AdapterClient:
    """Persistent NDJSON subprocess client with timeout & automatic crash recovery."""

    def __init__(self, spec: AdapterSpec, root_dir: Path | None = None):
        self.spec = spec
        self.root_dir = root_dir or Path.cwd()
        self.proc: subprocess.Popen[str] | None = None
        self.info: dict[str, Any] = {}
        self._lock = threading.Lock()
        self._stdout_q: queue.Queue[str | None] = queue.Queue()
        self._stderr_buf: list[str] = []
        self._reader_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None

    def _resolve_cmd(self) -> list[str]:
        out: list[str] = []
        for idx, tok in enumerate(self.spec.cmd):
            if tok == "{python}":
                import sys
                out.append(sys.executable)
            elif tok.startswith("./") or (idx == 0 and "/" in tok and not tok.startswith("/")):
                # Preserve venv symlinks (do not call Path.resolve())
                out.append(os.path.abspath(str(self.root_dir / tok)))
            else:
                out.append(tok)
        return out

    def _pump_stdout(self, pipe: Any, q: queue.Queue[str | None]) -> None:
        try:
            for line in pipe:
                q.put(line)
        except Exception:
            pass
        finally:
            q.put(None)

    def _pump_stderr(self, pipe: Any, buf: list[str]) -> None:
        try:
            for line in pipe:
                buf.append(line)
                if len(buf) > 40:
                    del buf[:20]
        except Exception:
            pass

    def start(self, timeout: float = 10.0) -> bool:
        self.stop()
        cmd = self._resolve_cmd()
        cwd = str((self.root_dir / self.spec.cwd).resolve()) if self.spec.cwd else str(self.root_dir)
        env = os.environ.copy()
        env.update(self.spec.env)
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
                text=True,
                bufsize=1,
            )
            self._stdout_q = queue.Queue()
            self._stderr_buf = []
            self._reader_thread = threading.Thread(
                target=self._pump_stdout,
                args=(self.proc.stdout, self._stdout_q),
                daemon=True,
            )
            self._stderr_thread = threading.Thread(
                target=self._pump_stderr,
                args=(self.proc.stderr, self._stderr_buf),
                daemon=True,
            )
            self._reader_thread.start()
            self._stderr_thread.start()
            resp = self._call_unlocked({"op": "info"}, timeout=timeout)
            if resp.get("ok"):
                self.info = resp
                return True
            self.info = resp
            self.stop()
            return False
        except Exception as exc:
            self.info = {"ok": False, "err": f"start failed: {exc}"}
            self.stop()
            return False

    def stop(self) -> None:
        if self.proc is not None:
            for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass
            try:
                self.proc.kill()
                self.proc.wait(timeout=1.0)
            except Exception:
                pass
            self.proc = None

    def _call_unlocked(self, req: dict[str, Any], timeout: float) -> dict[str, Any]:
        if self.proc is None or self.proc.poll() is not None:
            return {"ok": False, "crash": True, "err": "adapter process not running"}
        assert self.proc.stdin is not None
        try:
            self.proc.stdin.write(json.dumps(req) + "\n")
            self.proc.stdin.flush()
        except Exception as exc:
            self.stop()
            return {"ok": False, "crash": True, "err": f"stdin write failed: {exc}"}

        try:
            line = self._stdout_q.get(timeout=timeout)
        except queue.Empty:
            self.stop()
            return {"ok": False, "timeout": True, "err": f"timeout after {timeout:.1f}s"}

        if line is None:
            rc = self.proc.poll()
            err_txt = "".join(self._stderr_buf)[-500:]
            self.stop()
            return {"ok": False, "crash": True, "returncode": rc, "err": f"PROCESS CRASH rc={rc}: {err_txt}"}

        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as exc:
            self.stop()
            return {"ok": False, "crash": True, "err": f"invalid JSON from adapter: {exc} ({line[:120]!r})"}
        if not isinstance(parsed, dict):
            self.stop()
            return {"ok": False, "crash": True, "err": f"non-object JSON from adapter: {type(parsed).__name__}"}
        return parsed

    def call(self, req: dict[str, Any], timeout: float = 10.0) -> dict[str, Any]:
        with self._lock:
            if self.proc is None or self.proc.poll() is not None:
                if not self.start(timeout=timeout):
                    return {"ok": False, "crash": True, "err": f"restart failed: {self.info.get('err', '')}"}
            return self._call_unlocked(req, timeout=timeout)


def load_manifest(manifest_path: Path) -> list[AdapterSpec]:
    data = json.loads(manifest_path.read_text())
    entries = data["adapters"] if isinstance(data, dict) else data
    specs: list[AdapterSpec] = []
    for e in entries:
        specs.append(
            AdapterSpec(
                adapter_id=e["adapter_id"],
                language=e.get("language", "unknown"),
                cmd=list(e["cmd"]),
                target_repo=e.get("target_repo", ""),
                cwd=e.get("cwd"),
                env=dict(e.get("env", {})),
            )
        )
    return specs


def classify_outcome(adapter_id: str, resp: dict[str, Any], elapsed_ms: float) -> AdapterOutcome:
    if resp.get("timeout"):
        return AdapterOutcome(adapter_id=adapter_id, status="TIMEOUT", elapsed_ms=elapsed_ms, err=str(resp.get("err", "")), raw=resp)
    if resp.get("crash") or resp.get("panic") or not resp.get("ok", False):
        return AdapterOutcome(adapter_id=adapter_id, status="CRASH_OR_PANIC", elapsed_ms=elapsed_ms, err=str(resp.get("err", "crash")), raw=resp)
    if resp.get("unsupported"):
        return AdapterOutcome(adapter_id=adapter_id, status="UNSUPPORTED", elapsed_ms=elapsed_ms, err=str(resp.get("err", "")), raw=resp)
    accepted = bool(resp.get("accepted", False))
    return AdapterOutcome(
        adapter_id=adapter_id,
        status="ACCEPT" if accepted else "REJECT",
        accepted=accepted,
        elapsed_ms=elapsed_ms,
        err=str(resp.get("err", ""))[:240],
        raw=resp,
    )


def classify_row_verdict(probe: ProbeSpec, outcomes: dict[str, AdapterOutcome]) -> tuple[str, list[str], list[str], list[str], list[str]]:
    accepting = sorted(aid for aid, o in outcomes.items() if o.status == "ACCEPT")
    rejecting = sorted(aid for aid, o in outcomes.items() if o.status == "REJECT")
    crashed = sorted(aid for aid, o in outcomes.items() if o.status in ("CRASH_OR_PANIC", "TIMEOUT"))
    unsupported = sorted(aid for aid, o in outcomes.items() if o.status == "UNSUPPORTED")

    if crashed:
        return "CRASH_OR_PANIC", accepting, rejecting, crashed, unsupported
    if not accepting and not rejecting:
        return "UNSUPPORTED", accepting, rejecting, crashed, unsupported
    if accepting and rejecting:
        return "SPLIT_DIVERGENCE", accepting, rejecting, crashed, unsupported

    # Full consensus across supported adapters
    if accepting and not rejecting:
        if probe.expect == "REJECT":
            return "SPEC_VIOLATION", accepting, rejecting, crashed, unsupported
        return "CONSENSUS_ACCEPT", accepting, rejecting, crashed, unsupported

    # All rejecting
    if probe.expect == "ACCEPT":
        return "SPEC_VIOLATION", accepting, rejecting, crashed, unsupported
    return "CONSENSUS_REJECT", accepting, rejecting, crashed, unsupported


class DifferentialBus:
    """Runs ProbeSpecs in parallel across N persistent multi-language adapters."""

    def __init__(self, specs: list[AdapterSpec], root_dir: Path | None = None, timeout: float = 10.0):
        self.root_dir = root_dir or Path.cwd()
        self.timeout = timeout
        self.clients: list[AdapterClient] = [AdapterClient(s, root_dir=self.root_dir) for s in specs]
        self.active: list[AdapterClient] = []

    def start_all(self) -> list[dict[str, Any]]:
        self.active = []
        meta: list[dict[str, Any]] = []
        for client in self.clients:
            ok = client.start(timeout=self.timeout)
            entry = {
                "adapter_id": client.spec.adapter_id,
                "language": client.spec.language,
                "target_repo": client.spec.target_repo,
                "ready": ok,
                "info": client.info,
            }
            meta.append(entry)
            if ok:
                self.active.append(client)
        return meta

    def stop_all(self) -> None:
        for client in self.clients:
            client.stop()
        self.active = []

    def run_probe(self, probe: ProbeSpec) -> DiffRow:
        req = dict(probe.payload)
        req.setdefault("op", probe.op)

        def _exec(client: AdapterClient) -> AdapterOutcome:
            t0 = time.perf_counter()
            resp = client.call(req, timeout=self.timeout)
            dt = (time.perf_counter() - t0) * 1000.0
            return classify_outcome(client.spec.adapter_id, resp, round(dt, 2))

        outcomes: dict[str, AdapterOutcome] = {}
        with ThreadPoolExecutor(max_workers=max(1, len(self.active))) as pool:
            futs = {pool.submit(_exec, c): c.spec.adapter_id for c in self.active}
            for fut, aid in futs.items():
                outcomes[aid] = fut.result()

        verdict, acc, rej, cr, unsup = classify_row_verdict(probe, outcomes)
        return DiffRow(
            probe_id=probe.probe_id,
            probe_class=probe.probe_class,
            title=probe.title,
            spec_ref=probe.spec_ref,
            op=probe.op,
            expect=probe.expect,
            severity=probe.severity,
            verdict=verdict,
            accepting=acc,
            rejecting=rej,
            crashed=cr,
            unsupported=unsup,
            outcomes=outcomes,
            notes=probe.notes,
        )

    def run_suite(self, domain: str, probes: list[ProbeSpec]) -> DiffReport:
        t0 = time.perf_counter()
        adapter_meta = self.start_all()
        try:
            rows = [self.run_probe(p) for p in probes]
        finally:
            self.stop_all()

        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        summary: dict[str, int] = {}
        for r in rows:
            summary[r.verdict] = summary.get(r.verdict, 0) + 1

        # Pairwise disagreement counts
        aids = [a["adapter_id"] for a in adapter_meta if a["ready"]]
        pairwise: dict[str, dict[str, int]] = {a: {b: 0 for b in aids} for a in aids}
        for r in rows:
            for a in aids:
                oa = r.outcomes.get(a)
                if not oa or oa.status not in ("ACCEPT", "REJECT"):
                    continue
                for b in aids:
                    if a == b:
                        continue
                    ob = r.outcomes.get(b)
                    if not ob or ob.status not in ("ACCEPT", "REJECT"):
                        continue
                    if oa.accepted != ob.accepted:
                        pairwise[a][b] += 1

        return DiffReport(
            schema_version="1.0",
            domain=domain,
            elapsed_ms=elapsed_ms,
            adapters=adapter_meta,
            total_probes=len(rows),
            summary=summary,
            pairwise_splits=pairwise,
            rows=rows,
        )
