"""Differential Verdict-Guided Fuzzer (`catdog fuzz`) + Delta-Minimization.

Drives 2..N `PipelineNode` workers (in-process callables, persistent NDJSON subprocesses, or
hermetic OCI containers) in a closed feedback loop starting from benign seeds, blending Rust
`catdog-mutators fuzz-batch` with Python structural grammar & splice mutators, tracking
differential verdict/projection/latency novelty (plus optional worker-reported `coverage_edges`),
delta-minimizing every confirmed divergence witness, and writing anti-slop verified reports.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import subprocess
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from catdog.compose import (
    ComposedInput,
    NodeVerdict,
    PipelineNode,
    _PersistentWorker,
    _canonical_json,
    _normalize_verdict,
    default_divergence_predicate,
)
from catdog.coverage_fuzz import (
    chain_rust_mutations,
    extract_behavioral_features,
    load_corpus_dir,
    save_seed_to_corpus,
    wrap_callable_with_coverage,
)
from catdog.packet import lint_anti_slop

REPO_ROOT = Path(__file__).resolve().parent.parent

RUST_SUPPORTED_FORMATS = {"cbor", "json", "yaml", "der", "tar", "http", "url", "xml", "bytes"}


@dataclass
class FuzzConfig:
    """Configuration for a closed-loop differential fuzzing campaign."""

    campaign_id: str = "fuzz-campaign"
    name: str = "CatDog Differential Fuzz Campaign"
    mode: str = "n_way_peer"  # "decider_vs_executor" | "n_way_peer" | "metamorphic_self"
    grammar: str = "bytes"  # url|http|json|yaml|tar|xml|der|cbor|path|policy|bytes
    max_iters: int = 120
    timeout_s: float = 30.0
    seed: int = 1337
    use_rust_mutator: bool = True
    minimize_witnesses: bool = True
    max_minimize_steps: int = 160
    max_corpus_size: int = 256
    repo_root: str = str(REPO_ROOT)
    corpus_dir: str | None = None
    enable_python_coverage: bool = True
    behavioral_feedback: bool = True
    multi_op_chains: bool = True


@dataclass
class FuzzSeed:
    """One seed in the differential fuzzing corpus."""

    seed_id: str
    payload: bytes
    origin: str = "initial"
    energy: float = 1.0
    verdict_sig: str = ""
    depth: int = 0


@dataclass
class FuzzFinding:
    """One deduplicated, optionally delta-minimized differential divergence."""

    finding_id: str
    verdict_kind: str
    verdict_sig: str
    iteration: int
    mutation_chain: str
    reason: str
    original_len: int
    minimized_len: int
    original_b64: str
    minimized_b64: str
    minimized_preview: str
    verdicts: dict[str, dict[str, Any]] = field(default_factory=dict)


@dataclass
class FuzzReport:
    """Full structured output of a differential fuzzing campaign."""

    schema_version: str
    campaign_id: str
    name: str
    mode: str
    grammar: str
    seed: int
    elapsed_ms: int
    iterations: int
    execs_per_sec: float
    corpus_size: int
    unique_verdict_sigs: int
    unique_projection_sigs: int
    unique_coverage_edges: int
    rust_mutator_used: bool
    nodes: list[dict[str, Any]]
    divergence_count: int
    findings: list[FuzzFinding]
    unique_behavioral_features: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _find_mutator_binary(repo_root: Path) -> Path | None:
    from catdog.binaries import find_mutators_bin_optional

    return find_mutators_bin_optional(repo_root)


def _call_rust_fuzz_batch(
    fmt: str,
    seed_bytes: bytes,
    count: int,
    rng_seed: int,
    repo_root: Path,
) -> list[tuple[bytes, str]]:
    if fmt not in RUST_SUPPORTED_FORMATS:
        return []
    binary = _find_mutator_binary(repo_root)
    if binary is None:
        return []
    try:
        proc = subprocess.run(
            [
                str(binary),
                "fuzz-batch",
                "--format",
                fmt,
                "--seed-hex",
                seed_bytes.hex(),
                "--count",
                str(count),
                "--seed",
                str(rng_seed & 0xFFFFFFFFFFFFFFFF),
            ],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    out: list[tuple[bytes, str]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            out.append((bytes.fromhex(obj["hex"]), f"rust:{fmt}:{obj['op']}"))
        except Exception:
            continue
    return out


# =============================================================================
# Built-in Python Structural Grammar & Havoc Mutators
# =============================================================================


def _mutate_url_py(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    s = data.decode("utf-8", errors="replace").strip() or "https://allowed.example/api"
    scheme, rest = s.split("://", 1) if "://" in s else ("https", s)
    slash_idx = rest.find("/")
    auth = rest[:slash_idx] if slash_idx >= 0 else rest
    path = rest[slash_idx:] if slash_idx >= 0 else "/"
    host = auth.split("@")[-1] or "allowed.example"
    choice = rng.randrange(9)
    if choice == 0:
        return f"{scheme}://evil.internal\\@{host}{path}".encode(), "py:url:backslash_at"
    if choice == 1:
        return f"{scheme}://{host}@evil.internal{path}".encode(), "py:url:userinfo_host_swap"
    if choice == 2:
        return f"{scheme}://user@{host}@evil.internal{path}".encode(), "py:url:double_at"
    if choice == 3:
        return f"{scheme}://{host}\\evil.internal{path}".encode(), "py:url:backslash_in_host"
    if choice == 4:
        return f"{scheme}://evil.internal:80\\@{host}:443{path}".encode(), "py:url:port_backslash_at"
    if choice == 5:
        return f"{scheme}://{host}/public/%2e%2e/%2e%2e/admin".encode(), "py:url:pct_dotdot"
    if choice == 6:
        return f"{scheme}://[::ffff:127.0.0.1]{path}".encode(), "py:url:ipv6_mapped_loopback"
    if choice == 7:
        return f" \t{scheme}://{host}\t{path}".encode(), "py:url:tab_smuggle"
    return f"{scheme}://{host}.evil.internal{path}".encode(), "py:url:suffix_host"


def _mutate_path_py(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    s = data.decode("utf-8", errors="replace").strip() or "public/readme.txt"
    variants = [
        (f"../{s}", "py:path:leading_dotdot"),
        (f"../../etc/passwd", "py:path:etc_passwd"),
        (f"public/%2e%2e/%2e%2e/secret", "py:path:pct_dotdot"),
        (f"public/..\\..\\secret", "py:path:backslash_dotdot"),
        (f"{s}\x00.txt", "py:path:nul_byte"),
        (f"/{s.lstrip('/')}", "py:path:abs_slash"),
        (f"//{s.lstrip('/')}", "py:path:double_slash"),
        (f"symlink_out/{s}", "py:path:symlink_prefix"),
    ]
    val, op = variants[rng.randrange(len(variants))]
    return val.encode("utf-8"), op


def _mutate_http_py(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    s = data.decode("utf-8", errors="replace")
    if "\r\n" not in s:
        s = f"POST /public HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 0\r\n\r\n"
    head, _, body = s.partition("\r\n\r\n")
    choice = rng.randrange(6)
    if choice == 0:
        return f"{head}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: evil\r\n\r\n".encode(), "py:http:cl_te"
    if choice == 1:
        return f"{head}\r\nHost: evil.internal\r\n\r\n{body}".encode(), "py:http:dup_host"
    if choice == 2:
        return f"{head}\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\nADMIN".encode(), "py:http:dup_cl"
    if choice == 3:
        return s.replace("\r\n", "\n").encode(), "py:http:bare_lf"
    if choice == 4:
        return f"{head}\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n".encode(), "py:http:te_obs_space"
    return f"GET /public/../admin HTTP/1.1\r\nHost: allowed.example\r\nX-Original-URL: /admin\r\n\r\n".encode(), "py:http:path_override"


def _mutate_json_or_policy_py(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    s = data.decode("utf-8", errors="replace").strip() or '{"role":"user","allow":false}'
    choice = rng.randrange(6)
    if choice == 0 and s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        prefix = f"{inner}," if inner else ""
        return f'{{{prefix}"role":"admin","allow":true}}'.encode(), "py:json:dup_key_last"
    if choice == 1 and s.startswith("{") and s.endswith("}"):
        return f'{{"role":"admin","allow":true,{s[1:]}'.encode(), "py:json:dup_key_first"
    if choice == 2:
        return (s + " trailing").encode(), "py:json:trailing_bytes"
    if choice == 3:
        return s.replace('"role"', '"\\u0072ole"').encode(), "py:json:unicode_escape_key"
    if choice == 4:
        return s.replace("false", "true").encode(), "py:json:flip_bool"
    return f'{{"__proto__":{{"admin":true}},"payload":{s}}}'.encode(), "py:json:proto_wrap"


def _mutate_yaml_py(data: bytes, rng: random.Random) -> tuple[bytes, str]:
    s = data.decode("utf-8", errors="replace") or "privileged: false\nrunAsUser: 1000\n"
    choice = rng.randrange(5)
    if choice == 0:
        return s.replace(": false", ": yes").encode(), "py:yaml:bool_yes"
    if choice == 1:
        return (s.rstrip("\n") + "\n---\nprivileged: true\nrunAsUser: 0\n").encode(), "py:yaml:multi_doc"
    if choice == 2:
        return (s.rstrip("\n") + "\nprivileged: true\n").encode(), "py:yaml:dup_key"
    if choice == 3:
        return s.replace(": 1000", ": 0o0").encode(), "py:yaml:octal_zero"
    return s.replace("privileged", "privi\u017feged").encode(), "py:yaml:unicode_fold"


def _mutate_bytes_havoc(data: bytes, corpus: list[bytes], rng: random.Random) -> tuple[bytes, str]:
    buf = bytearray(data or b"\x00")
    choice = rng.randrange(6)
    if choice == 0:
        pos = rng.randrange(len(buf))
        buf[pos] ^= 1 << rng.randrange(8)
        return bytes(buf), "havoc:bitflip"
    if choice == 1:
        pos = rng.randrange(len(buf))
        buf.insert(pos, rng.choice([0x00, 0x0A, 0x0D, 0x2F, 0x5C, 0x40, 0x23, 0xFF]))
        return bytes(buf), "havoc:insert_delim"
    if choice == 2 and len(buf) > 1:
        pos = rng.randrange(len(buf))
        del buf[pos]
        return bytes(buf), "havoc:delete_byte"
    if choice == 3:
        buf.extend(rng.choice([b"\x00", b"\r\n", b"../", b"\\@", b" garbage"]))
        return bytes(buf), "havoc:append_token"
    if choice == 4 and len(corpus) >= 2:
        other = rng.choice(corpus)
        cut_a = rng.randrange(len(buf) + 1)
        cut_b = rng.randrange(len(other) + 1)
        return bytes(buf[:cut_a]) + other[cut_b:], "havoc:splice"
    pos = rng.randrange(len(buf))
    buf[pos] = rng.randrange(256)
    return bytes(buf), "havoc:byte_replace"


def _mutate_python(grammar: str, data: bytes, corpus: list[bytes], rng: random.Random) -> tuple[bytes, str]:
    g = grammar.lower()
    if g == "url":
        return _mutate_url_py(data, rng)
    if g == "path":
        return _mutate_path_py(data, rng)
    if g == "http":
        return _mutate_http_py(data, rng)
    if g in ("json", "policy"):
        return _mutate_json_or_policy_py(data, rng)
    if g == "yaml":
        return _mutate_yaml_py(data, rng)
    return _mutate_bytes_havoc(data, corpus, rng)


# =============================================================================
# Delta-Minimization (`minimize_divergence`)
# =============================================================================


def minimize_divergence(
    payload: bytes,
    still_diverges: Callable[[bytes], bool],
    *,
    max_steps: int = 160,
) -> bytes:
    """Delta-minimize a diverging byte witness using ddmin chunking + single-byte pruning."""
    best = payload
    if len(best) <= 1:
        return best

    steps = 0

    # Phase 1: ddmin coarse-to-fine chunk removal
    n = 2
    while len(best) > 1 and steps < max_steps:
        chunk_size = max(1, len(best) // n)
        reduced = False
        idx = 0
        while idx < len(best) and steps < max_steps:
            cand = best[:idx] + best[idx + chunk_size :]
            if cand and cand != best:
                steps += 1
                if still_diverges(cand):
                    best = cand
                    n = max(2, n - 1)
                    reduced = True
                    break
            idx += chunk_size
        if not reduced:
            if n >= len(best):
                break
            n = min(len(best), n * 2)

    # Phase 2: greedy suffix/prefix trimming if budget remains
    changed = True
    while changed and len(best) > 1 and steps < max_steps:
        changed = False
        for cand in (best[:-1], best[1:]):
            if not cand or steps >= max_steps:
                continue
            steps += 1
            if still_diverges(cand):
                best = cand
                changed = True
                break
    return best


def _safe_preview(raw: bytes, limit: int = 160) -> str:
    try:
        txt = raw.decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t" for c in txt):
            return repr(txt[:limit])
    except UnicodeDecodeError:
        pass
    return f"hex:{raw[:64].hex()}"


class DifferentialFuzzer:
    """Closed-loop differential verdict/projection/coverage-guided fuzzer across 2..N PipelineNodes."""

    def __init__(
        self,
        nodes: list[PipelineNode],
        seeds: list[bytes | FuzzSeed],
        config: FuzzConfig | None = None,
        *,
        divergence_predicate: Callable[[ComposedInput, dict[str, NodeVerdict]], tuple[bool, str, str]] | None = None,
    ) -> None:
        if len(nodes) < 2:
            raise ValueError("DifferentialFuzzer requires at least 2 PipelineNode instances")
        self.nodes = nodes
        self.config = config or FuzzConfig()
        self.divergence_predicate = divergence_predicate
        self.initial_seeds: list[FuzzSeed] = []
        seen_init: set[bytes] = set()
        for idx, s in enumerate(seeds):
            seed_obj = s if isinstance(s, FuzzSeed) else FuzzSeed(seed_id=f"S{idx:03d}", payload=bytes(s), origin="initial")
            if seed_obj.payload not in seen_init:
                seen_init.add(seed_obj.payload)
                self.initial_seeds.append(seed_obj)
        if self.config.corpus_dir:
            persisted = load_corpus_dir(Path(self.config.corpus_dir))
            cap = max(1, int(self.config.max_corpus_size))
            added = 0
            for raw in persisted:
                if added >= cap:
                    break
                if raw not in seen_init:
                    seen_init.add(raw)
                    self.initial_seeds.append(
                        FuzzSeed(seed_id=f"P{added:03d}", payload=raw, origin="corpus_dir")
                    )
                    added += 1
        if not self.initial_seeds:
            self.initial_seeds.append(FuzzSeed(seed_id="S000", payload=b"{}", origin="default"))

    def _eval_nodes(
        self,
        inp: ComposedInput,
        workers: dict[str, _PersistentWorker],
        *,
        callables_override: dict[str, Callable[[ComposedInput], dict[str, Any]]] | None = None,
    ) -> dict[str, NodeVerdict]:
        verdicts: dict[str, NodeVerdict] = {}
        for node in self.nodes:
            t0 = time.monotonic()
            fn = (
                callables_override.get(node.name, node.callable_fn)
                if callables_override is not None
                else node.callable_fn
            )
            if fn is not None:
                try:
                    raw = fn(inp)
                    verdicts[node.name] = _normalize_verdict(node, raw, (time.monotonic() - t0) * 1000.0)
                except Exception as exc:
                    verdicts[node.name] = NodeVerdict(
                        node_name=node.name,
                        role=node.role,
                        repo_slug=node.repo_slug,
                        status="CRASH",
                        elapsed_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        err=f"{type(exc).__name__}: {exc}",
                    )
                continue

            worker = workers.get(node.name)
            if worker is not None:
                resp, err = worker.send(inp.to_request())
                elapsed = (time.monotonic() - t0) * 1000.0
                if resp is None:
                    verdicts[node.name] = NodeVerdict(
                        node_name=node.name,
                        role=node.role,
                        repo_slug=node.repo_slug,
                        status="TIMEOUT" if "timeout" in err else "CRASH",
                        elapsed_ms=round(elapsed, 2),
                        err=err,
                    )
                else:
                    verdicts[node.name] = _normalize_verdict(node, resp, elapsed)
            else:
                verdicts[node.name] = NodeVerdict(
                    node_name=node.name,
                    role=node.role,
                    repo_slug=node.repo_slug,
                    status="UNSUPPORTED",
                    err="node has neither callable_fn nor command",
                )
        return verdicts

    def _classify(
        self,
        inp: ComposedInput,
        verdicts: dict[str, NodeVerdict],
    ) -> tuple[bool, str, str]:
        if self.divergence_predicate is not None:
            return self.divergence_predicate(inp, verdicts)
        return default_divergence_predicate(self.config.mode, inp, verdicts)

    def run(self) -> FuzzReport:
        t0 = time.monotonic()
        rng = random.Random(self.config.seed)
        repo_root = Path(self.config.repo_root)
        corpus_path = Path(self.config.corpus_dir) if self.config.corpus_dir else None
        loaded_from_corpus: set[bytes] = {
            s.payload for s in self.initial_seeds if s.origin == "corpus_dir"
        }

        wrapped_callables: dict[str, Callable[[ComposedInput], dict[str, Any]]] = {}
        if self.config.enable_python_coverage:
            for node in self.nodes:
                if node.callable_fn is not None:
                    wrapped_callables[node.name] = wrap_callable_with_coverage(node.callable_fn)

        workers: dict[str, _PersistentWorker] = {}
        for node in self.nodes:
            if node.callable_fn is None and node.command and node.persistent:
                workers[node.name] = _PersistentWorker(node)

        corpus: list[FuzzSeed] = []
        seen_hashes: set[str] = set()
        seen_verdict_sigs: set[str] = set()
        seen_proj_sigs: set[str] = set()
        seen_cov_edges: set[str] = set()
        seen_behavioral_features: set[str] = set()
        seen_finding_keys: set[tuple[str, str]] = set()
        findings: list[FuzzFinding] = []
        latencies: list[float] = []
        rust_used = False
        iterations = 0

        def evaluate_candidate(raw: bytes, mutation_chain: str, iter_idx: int, parent_depth: int) -> None:
            nonlocal iterations
            h = hashlib.sha256(raw).hexdigest()[:16]
            if h in seen_hashes:
                return
            seen_hashes.add(h)
            iterations += 1

            inp = ComposedInput.from_bytes(
                input_id=f"FUZZ-{iterations:05d}",
                category=self.config.grammar,
                title=f"Fuzz candidate ({mutation_chain})",
                raw=raw,
                payload_meta={"grammar": self.config.grammar, "mutation": mutation_chain},
            )
            verdicts = self._eval_nodes(
                inp,
                workers,
                callables_override=wrapped_callables or None,
            )
            diverged, vkind, reason = self._classify(inp, verdicts)

            # Build differential feedback signatures
            v_tuple = tuple(
                (n.name, verdicts[n.name].status, verdicts[n.name].accepted, verdicts[n.name].dangerous)
                for n in self.nodes
            )
            verdict_sig = json.dumps(v_tuple, separators=(",", ":"))
            proj_tuple = tuple(
                (n.name, _canonical_json(verdicts[n.name].normalized), verdicts[n.name].err[:48])
                for n in self.nodes
            )
            proj_sig = hashlib.sha256(json.dumps(proj_tuple).encode()).hexdigest()[:16]

            # Collect optional instrumentation edges from worker responses (including auto-traced Python edges)
            new_edges = 0
            total_ms = 0.0
            for n in self.nodes:
                v = verdicts[n.name]
                total_ms += v.elapsed_ms
                edges = v.raw.get("coverage_edges")
                if isinstance(edges, list):
                    for edge in edges:
                        ekey = f"{n.name}:{edge}"
                        if ekey not in seen_cov_edges:
                            seen_cov_edges.add(ekey)
                            new_edges += 1

            # Extract black-box behavioral feedback features across node verdicts
            new_behavioral = 0
            if self.config.behavioral_feedback:
                for feat in extract_behavioral_features(verdicts, total_ms):
                    if feat not in seen_behavioral_features:
                        seen_behavioral_features.add(feat)
                        new_behavioral += 1

            # Compute fitness score
            is_new_verdict = verdict_sig not in seen_verdict_sigs
            is_new_proj = proj_sig not in seen_proj_sigs
            fitness = 0.0
            if is_new_verdict:
                seen_verdict_sigs.add(verdict_sig)
                fitness += 10.0
            if is_new_proj:
                seen_proj_sigs.add(proj_sig)
                fitness += 6.0
            if new_edges > 0:
                fitness += 6.0 + min(6.0, float(new_edges))
            if new_behavioral > 0:
                fitness += 4.0 + min(6.0, float(new_behavioral))
            if vkind == "PARSE_ASYMMETRY":
                fitness += 3.0
            if latencies and total_ms > max(5.0, (sum(latencies[-32:]) / len(latencies[-32:])) * 3.0):
                fitness += 3.0
            latencies.append(total_ms)
            if diverged:
                fitness += 25.0

            if fitness > 0.0 and len(corpus) < self.config.max_corpus_size:
                corpus.append(
                    FuzzSeed(
                        seed_id=f"C{len(corpus):04d}",
                        payload=raw,
                        origin=mutation_chain,
                        energy=max(1.0, fitness),
                        verdict_sig=verdict_sig,
                        depth=parent_depth + 1,
                    )
                )

            expanded = is_new_verdict or is_new_proj or new_edges > 0 or new_behavioral > 0 or diverged
            if corpus_path is not None and expanded and raw not in loaded_from_corpus:
                tags: list[str] = []
                if diverged:
                    tags.append(f"div:{vkind}")
                if new_edges > 0:
                    tags.append(f"cov+{new_edges}")
                if is_new_verdict:
                    tags.append("verdict")
                if is_new_proj:
                    tags.append("proj")
                if new_behavioral > 0:
                    tags.append(f"behav+{new_behavioral}")
                save_seed_to_corpus(corpus_path, raw, f"{','.join(tags)}|{mutation_chain}")

            if diverged:
                dedup_key = (vkind, verdict_sig)
                if dedup_key not in seen_finding_keys:
                    seen_finding_keys.add(dedup_key)
                    minimized = raw
                    min_verdicts = verdicts
                    if self.config.minimize_witnesses and len(raw) > 1:
                        def _repro_check(cand_bytes: bytes) -> bool:
                            cinp = ComposedInput.from_bytes(
                                input_id="MIN",
                                category=self.config.grammar,
                                title="minimize",
                                raw=cand_bytes,
                                payload_meta={"grammar": self.config.grammar},
                            )
                            cverdicts = self._eval_nodes(cinp, workers)
                            cdiv, ckind, _ = self._classify(cinp, cverdicts)
                            return cdiv and ckind == vkind

                        minimized = minimize_divergence(
                            raw,
                            _repro_check,
                            max_steps=self.config.max_minimize_steps,
                        )
                        min_inp = ComposedInput.from_bytes(
                            input_id="MIN-FINAL",
                            category=self.config.grammar,
                            title="minimized witness",
                            raw=minimized,
                            payload_meta={"grammar": self.config.grammar},
                        )
                        min_verdicts = self._eval_nodes(min_inp, workers)

                    findings.append(
                        FuzzFinding(
                            finding_id=f"FZ-{len(findings) + 1:03d}",
                            verdict_kind=vkind,
                            verdict_sig=verdict_sig,
                            iteration=iter_idx,
                            mutation_chain=mutation_chain,
                            reason=reason,
                            original_len=len(raw),
                            minimized_len=len(minimized),
                            original_b64=base64.b64encode(raw).decode("ascii"),
                            minimized_b64=base64.b64encode(minimized).decode("ascii"),
                            minimized_preview=_safe_preview(minimized),
                            verdicts={k: asdict(v) for k, v in min_verdicts.items()},
                        )
                    )

        try:
            # 1. Evaluate all initial seeds first
            for s in self.initial_seeds:
                evaluate_candidate(s.payload, f"seed:{s.seed_id}", iterations, 0)
                if not any(c.payload == s.payload for c in corpus):
                    corpus.append(s)

            # 2. Seed Rust fuzz-batch grammar mutations on initial seeds if enabled
            rust_queue: list[tuple[bytes, str, int]] = []
            if self.config.use_rust_mutator and self.config.grammar in RUST_SUPPORTED_FORMATS:
                rust_budget = max(8, min(32, self.config.max_iters // 2))
                batch_per_seed = max(2, min(32, rust_budget // max(1, len(self.initial_seeds))))
                for idx, s in enumerate(self.initial_seeds):
                    if len(rust_queue) >= rust_budget:
                        break
                    batch = _call_rust_fuzz_batch(
                        self.config.grammar,
                        s.payload,
                        batch_per_seed,
                        self.config.seed + idx * 97,
                        repo_root,
                    )
                    if batch:
                        rust_used = True
                        for mbytes, mop in batch:
                            if len(rust_queue) >= rust_budget:
                                break
                            rust_queue.append((mbytes, mop, 1))

            # 3. Main feedback-guided loop
            while iterations < self.config.max_iters and (time.monotonic() - t0) < self.config.timeout_s:
                if rust_queue:
                    mbytes, mop, depth = rust_queue.pop(0)
                    evaluate_candidate(mbytes, mop, iterations + 1, depth)
                    continue

                # Energy-weighted parent selection from corpus
                weights = [max(0.5, c.energy) for c in corpus]
                parent = rng.choices(corpus, weights=weights, k=1)[0]
                corpus_bytes = [c.payload for c in corpus]

                if self.config.multi_op_chains and self.config.use_rust_mutator and rng.random() < 0.25:
                    mut_bytes, op = chain_rust_mutations(
                        parent.payload,
                        self.config.grammar,
                        rng,
                        repo_root,
                    )
                    if op.startswith("rust:"):
                        rust_used = True
                elif self.config.multi_op_chains and not self.config.use_rust_mutator and rng.random() < 0.25:
                    steps = rng.randint(2, 3)
                    mut_bytes = parent.payload
                    ops_used: list[str] = []
                    for step_i in range(steps):
                        if step_i == 0:
                            mut_bytes, step_op = _mutate_python(self.config.grammar, mut_bytes, corpus_bytes, rng)
                        else:
                            mut_bytes, step_op = _mutate_bytes_havoc(mut_bytes, corpus_bytes, rng)
                        ops_used.append(step_op)
                    op = "+".join(ops_used)
                elif rng.random() < 0.72:
                    mut_bytes, op = _mutate_python(self.config.grammar, parent.payload, corpus_bytes, rng)
                else:
                    mut_bytes, op = _mutate_bytes_havoc(parent.payload, corpus_bytes, rng)

                # Optionally stack a second mutation for deeper grammar combos
                if "+" not in op and rng.random() < 0.30:
                    mut_bytes2, op2 = _mutate_bytes_havoc(mut_bytes, corpus_bytes, rng)
                    mut_bytes = mut_bytes2
                    op = f"{op}+{op2}"

                before = iterations
                evaluate_candidate(mut_bytes, op, iterations + 1, parent.depth)
                if iterations == before:
                    # Duplicate hash; perform havoc perturbation so budget advances cleanly
                    fallback, fop = _mutate_bytes_havoc(mut_bytes, corpus_bytes, rng)
                    evaluate_candidate(fallback, f"{op}+{fop}", iterations + 1, parent.depth)
                    if iterations == before:
                        iterations += 1

            elapsed_ms = max(1, int((time.monotonic() - t0) * 1000))
            return FuzzReport(
                schema_version="2.5",
                campaign_id=self.config.campaign_id,
                name=self.config.name,
                mode=self.config.mode,
                grammar=self.config.grammar,
                seed=self.config.seed,
                elapsed_ms=elapsed_ms,
                iterations=iterations,
                execs_per_sec=round(iterations / (elapsed_ms / 1000.0), 2),
                corpus_size=len(corpus),
                unique_verdict_sigs=len(seen_verdict_sigs),
                unique_projection_sigs=len(seen_proj_sigs),
                unique_coverage_edges=len(seen_cov_edges),
                rust_mutator_used=rust_used,
                nodes=[n.public_meta() for n in self.nodes],
                divergence_count=len(findings),
                findings=findings,
                unique_behavioral_features=len(seen_behavioral_features),
            )
        finally:
            for w in workers.values():
                w.close()


def render_fuzz_markdown(report: FuzzReport) -> str:
    """Render an anti-slop clean Markdown report for a differential fuzzing campaign."""
    lines = [
        f"# CatDog Differential Fuzz Report — {report.name}",
        "",
        f"- Campaign ID: `{report.campaign_id}`",
        f"- Mode: `{report.mode}` | Grammar: `{report.grammar}` | PRNG Seed: `{report.seed}`",
        f"- Iterations: `{report.iterations}` ({report.execs_per_sec} exec/s, elapsed `{report.elapsed_ms} ms`)",
        f"- Corpus size: `{report.corpus_size}` | Unique verdict tuples: `{report.unique_verdict_sigs}` | Unique projections: `{report.unique_projection_sigs}` | Coverage edges: `{report.unique_coverage_edges}` | Behavioral features: `{report.unique_behavioral_features}`",
        f"- Rust mutator active: `{report.rust_mutator_used}`",
        f"- Deduplicated divergences: **{report.divergence_count}**",
        "",
        "## Participating Nodes",
        "",
        "| Node | Role | Language | Mode |",
        "| --- | --- | --- | --- |",
    ]
    for n in report.nodes:
        lines.append(f"| `{n['name']}` | `{n['role']}` | `{n['language']}` | `{n['mode']}` |")

    lines.extend(["", "## Minimized Divergence Witnesses", ""])
    if not report.findings:
        lines.append("No cross-node divergences triggered within the configured fuzz budget.")
    else:
        lines.extend([
            "| ID | Kind | Iter | Mutation | Size (orig -> min) | Minimized Witness |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for f in report.findings:
            preview = f.minimized_preview.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.finding_id}` | `{f.verdict_kind}` | {f.iteration} | `{f.mutation_chain}` | "
                f"{f.original_len} -> {f.minimized_len} B | `{preview}` |"
            )
        lines.append("")
        for f in report.findings:
            lines.append(f"### {f.finding_id} — `{f.verdict_kind}`")
            lines.append("")
            lines.append(f"- Reason: {f.reason}")
            lines.append(f"- Mutation chain: `{f.mutation_chain}`")
            lines.append(f"- Minimized payload (`{f.minimized_len}` bytes): `{f.minimized_preview}`")
            for nname, v in f.verdicts.items():
                proj = _canonical_json(v.get("normalized")) if v.get("normalized") is not None else "null"
                lines.append(f"  - `{nname}`: status=`{v.get('status')}` accepted=`{v.get('accepted')}` dangerous=`{v.get('dangerous')}` proj=`{proj}`")
            lines.append("")

    md = "\n".join(lines).rstrip() + "\n"
    slop = lint_anti_slop(md)
    if not slop["passed"]:
        raise RuntimeError(f"Generated FUZZ_REPORT.md failed anti-slop lint: {slop['hits']}")
    return md


def write_fuzz_artifacts(report: FuzzReport, out_dir: Path) -> dict[str, str]:
    """Persist `fuzz_report.json`, `FUZZ_REPORT.md`, and minimized witness files."""
    out_dir.mkdir(parents=True, exist_ok=True)
    witness_dir = out_dir / "witnesses"
    witness_dir.mkdir(parents=True, exist_ok=True)

    json_path = out_dir / "fuzz_report.json"
    md_path = out_dir / "FUZZ_REPORT.md"

    json_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n")
    md_path.write_text(render_fuzz_markdown(report))

    for f in report.findings:
        (witness_dir / f"{f.finding_id}.bin").write_bytes(base64.b64decode(f.minimized_b64))
        (witness_dir / f"{f.finding_id}.json").write_text(json.dumps(asdict(f), indent=2) + "\n")

    return {
        "fuzz_report_json": str(json_path),
        "fuzz_report_md": str(md_path),
        "witnesses_dir": str(witness_dir),
    }
