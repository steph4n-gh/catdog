"""Hermetic Containerized OCI Worker Runtime (`docker` / `podman`) for CatDog pipelines.

Wraps untrusted or foreign-toolchain differential workers (C/C++, Java, Rust, Go, Python, Node)
in hardened rootless/unprivileged OCI invocations (`--network=none`, `--read-only`,
`--cap-drop=ALL`, `--security-opt=no-new-privileges`, memory/CPU/PID caps, confined mounts)
and exposes them directly as `PipelineNode` instances for `catdog compose` and `catdog fuzz`.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from catdog.compose import PipelineNode

_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_ALLOWED_NETWORKS = {"none"}


@dataclass
class ContainerWorkerConfig:
    """Hardened OCI container specification for a persistent NDJSON CatDog worker."""

    name: str
    image: str
    command: list[str] = field(default_factory=list)
    role: str = "peer"
    repo_slug: str = ""
    language: str = "unknown"
    runtime: str | None = None  # "docker" | "podman" | None (auto-detect)
    memory_limit: str = "512m"
    cpu_limit: str = "1.0"
    pids_limit: int = 128
    tmpfs_size: str = "64m"
    mounts: list[str] = field(default_factory=list)  # "host_path:container_path[:ro|rw]"
    env: dict[str, str] = field(default_factory=dict)
    workdir: str = "/work"
    user: str = "65532:65532"
    read_only: bool = True
    network: str = "none"
    persistent: bool = True
    timeout: float = 20.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ContainerWorkerConfig":
        cont = data.get("container", data)
        return cls(
            name=str(data.get("name", cont.get("name", "container-worker"))),
            image=str(cont["image"]),
            command=list(cont.get("command", data.get("command", []))),
            role=str(data.get("role", cont.get("role", "peer"))),
            repo_slug=str(data.get("repo_slug", cont.get("repo_slug", ""))),
            language=str(data.get("language", cont.get("language", "unknown"))),
            runtime=cont.get("runtime"),
            memory_limit=str(cont.get("memory_limit", "512m")),
            cpu_limit=str(cont.get("cpu_limit", "1.0")),
            pids_limit=int(cont.get("pids_limit", 128)),
            tmpfs_size=str(cont.get("tmpfs_size", "64m")),
            mounts=list(cont.get("mounts", [])),
            env=dict(cont.get("env", data.get("env", {}))),
            workdir=str(cont.get("workdir", "/work")),
            user=str(cont.get("user", "65532:65532")),
            read_only=bool(cont.get("read_only", True)),
            network=str(cont.get("network", "none")),
            persistent=bool(data.get("persistent", cont.get("persistent", True))),
            timeout=float(data.get("timeout", cont.get("timeout", 20.0))),
        )


def detect_container_runtime(preferred: str | None = None, *, timeout: float = 2.0) -> dict[str, Any]:
    """Detect installed OCI runtime (`docker` or `podman`) and check daemon reachability cleanly."""
    order = [preferred] if preferred in ("docker", "podman") else ["docker", "podman"]
    checked: list[dict[str, Any]] = []
    for rt in order:
        binary = shutil.which(rt)
        if not binary:
            checked.append({"runtime": rt, "binary": None, "installed": False, "daemon_ready": False, "detail": "not found in PATH"})
            continue
        daemon_ready = False
        detail = ""
        try:
            proc = subprocess.run(
                [binary, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0:
                daemon_ready = True
                detail = proc.stdout.strip() or "ready"
            else:
                detail = (proc.stderr.strip() or proc.stdout.strip() or f"exit={proc.returncode}")[:200]
        except subprocess.TimeoutExpired:
            detail = f"daemon check timed out after {timeout}s"
        except OSError as exc:
            detail = str(exc)
        entry = {
            "runtime": rt,
            "binary": binary,
            "installed": True,
            "daemon_ready": daemon_ready,
            "detail": detail,
        }
        checked.append(entry)
        if daemon_ready:
            return {
                "available": True,
                "runtime": rt,
                "binary": binary,
                "daemon_ready": True,
                "detail": detail,
                "checked": checked,
            }

    first_installed = next((c for c in checked if c["installed"]), None)
    return {
        "available": False,
        "runtime": first_installed["runtime"] if first_installed else None,
        "binary": first_installed["binary"] if first_installed else None,
        "daemon_ready": False,
        "detail": first_installed["detail"] if first_installed else "neither docker nor podman found in PATH",
        "checked": checked,
    }


def _validate_mount(spec: str, *, allowed_mount_root: Path | None = None) -> str:
    parts = spec.split(":")
    if len(parts) not in (2, 3):
        raise ValueError(f"invalid mount spec `{spec}`: expected host:container[:ro|rw]")
    host_raw, container_raw = parts[0], parts[1]
    mode = parts[2] if len(parts) == 3 else "ro"
    if mode not in ("ro", "rw"):
        raise ValueError(f"invalid mount mode `{mode}` in `{spec}` (allowed: ro, rw)")
    if ".." in Path(host_raw).parts or ".." in Path(container_raw).parts:
        raise ValueError(f"path traversal forbidden in mount spec `{spec}`")
    if not container_raw.startswith("/"):
        raise ValueError(f"container mount target `{container_raw}` must be an absolute path")

    host_resolved = Path(host_raw).resolve()
    if allowed_mount_root is not None:
        root_resolved = allowed_mount_root.resolve()
        try:
            host_resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise PermissionError(
                f"host mount `{host_resolved}` escapes allowed_mount_root `{root_resolved}`"
            ) from exc
    return f"{host_resolved}:{container_raw}:{mode}"


def build_container_command(
    cfg: ContainerWorkerConfig,
    *,
    allowed_mount_root: Path | None = None,
    runtime_binary: str | None = None,
) -> list[str]:
    """Build a hardened, hermetic OCI `run` argv list for a CatDog worker."""
    if not cfg.image or cfg.image.startswith("-") or not _IMAGE_RE.match(cfg.image):
        raise ValueError(f"invalid OCI image reference: {cfg.image!r}")
    if cfg.network not in _ALLOWED_NETWORKS:
        raise ValueError(f"hermetic container workers require network='none', got {cfg.network!r}")
    if cfg.pids_limit <= 0 or cfg.pids_limit > 4096:
        raise ValueError(f"pids_limit must be within 1..4096, got {cfg.pids_limit}")

    rt = runtime_binary or cfg.runtime or "docker"
    if rt not in ("docker", "podman") and Path(rt).name not in ("docker", "podman"):
        raise ValueError(f"unsupported container runtime: {rt!r}")

    argv: list[str] = [
        rt,
        "run",
        "--rm",
        "-i",
        f"--network={cfg.network}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={cfg.pids_limit}",
        f"--memory={cfg.memory_limit}",
        f"--cpus={cfg.cpu_limit}",
        f"--tmpfs=/tmp:rw,noexec,nosuid,size={cfg.tmpfs_size}",
    ]
    if cfg.read_only:
        argv.append("--read-only")
    if cfg.user:
        argv.extend(["--user", cfg.user])
    if cfg.workdir:
        if not cfg.workdir.startswith("/") or ".." in Path(cfg.workdir).parts:
            raise ValueError(f"invalid container workdir: {cfg.workdir!r}")
        argv.extend(["-w", cfg.workdir])

    for mount_spec in cfg.mounts:
        validated = _validate_mount(mount_spec, allowed_mount_root=allowed_mount_root)
        argv.extend(["-v", validated])

    for k, v in sorted(cfg.env.items()):
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"invalid environment variable key: {k!r}")
        argv.extend(["-e", f"{k}={v}"])

    argv.append(cfg.image)
    argv.extend(cfg.command)
    return argv


def to_pipeline_node(
    cfg: ContainerWorkerConfig,
    *,
    allowed_mount_root: Path | None = None,
    runtime_binary: str | None = None,
) -> PipelineNode:
    """Convert a ContainerWorkerConfig into a ComposedOracleRunner/Fuzzer `PipelineNode`."""
    argv = build_container_command(
        cfg,
        allowed_mount_root=allowed_mount_root,
        runtime_binary=runtime_binary,
    )
    return PipelineNode(
        name=cfg.name,
        role=cfg.role,
        repo_slug=cfg.repo_slug,
        language=cfg.language,
        command=argv,
        persistent=cfg.persistent,
        timeout=cfg.timeout,
    )


DOCKERFILE_TEMPLATES: dict[str, str] = {
    "c_cpp": """# syntax=docker/dockerfile:1
FROM {base_image} AS builder
WORKDIR /src
COPY . .
RUN cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel

FROM debian:bookworm-slim
RUN useradd -u 65532 -M -s /usr/sbin/nologin catdog
WORKDIR /work
COPY --from=builder /src/build/worker /usr/local/bin/worker
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
    "java_maven": """# syntax=docker/dockerfile:1
FROM {base_image} AS builder
WORKDIR /src
COPY pom.xml .
COPY src ./src
RUN mvn -q -DskipTests package

FROM eclipse-temurin:21-jre-alpine
WORKDIR /work
COPY --from=builder /src/target/worker.jar /work/worker.jar
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
    "go": """# syntax=docker/dockerfile:1
FROM {base_image} AS builder
WORKDIR /src
COPY go.mod go.sum* ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/worker .

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /work
COPY --from=builder /out/worker /usr/local/bin/worker
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
    "rust": """# syntax=docker/dockerfile:1
FROM {base_image} AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /work
COPY --from=builder /src/target/release/worker /usr/local/bin/worker
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
    "python": """# syntax=docker/dockerfile:1
FROM {base_image}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /work
COPY worker.py /work/worker.py
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
    "node": """# syntax=docker/dockerfile:1
FROM {base_image}
ENV NODE_ENV=production
WORKDIR /work
COPY worker.mjs /work/worker.mjs
USER 65532:65532
ENTRYPOINT {entrypoint}
""",
}

_DEFAULT_BASE_IMAGES: dict[str, str] = {
    "c_cpp": "gcc:14-bookworm",
    "java_maven": "maven:3.9-eclipse-temurin-21",
    "go": "golang:1.24-bookworm",
    "rust": "rust:1.85-bookworm",
    "python": "python:3.13-slim",
    "node": "node:22-slim",
}

_DEFAULT_ENTRYPOINTS: dict[str, list[str]] = {
    "c_cpp": ["/usr/local/bin/worker"],
    "java_maven": ["java", "-jar", "/work/worker.jar"],
    "go": ["/usr/local/bin/worker"],
    "rust": ["/usr/local/bin/worker"],
    "python": ["python3", "/work/worker.py"],
    "node": ["node", "/work/worker.mjs"],
}


def render_worker_dockerfile(
    stack: str,
    *,
    entrypoint_cmd: list[str] | None = None,
    base_image: str | None = None,
) -> str:
    """Render a non-root hermetic multi-stage Dockerfile for a CatDog NDJSON worker."""
    key = stack.strip().lower()
    if key not in DOCKERFILE_TEMPLATES:
        raise ValueError(f"unsupported worker stack `{stack}` (valid: {sorted(DOCKERFILE_TEMPLATES)})")
    import json

    img = base_image or _DEFAULT_BASE_IMAGES[key]
    ep = entrypoint_cmd or _DEFAULT_ENTRYPOINTS[key]
    return DOCKERFILE_TEMPLATES[key].format(
        base_image=img,
        entrypoint=json.dumps(ep),
    )
