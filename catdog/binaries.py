"""Centralized Rust binary locator for `catdog-cartographer` and `catdog-mutators`.

Resolution order (deterministic, works both in dev checkouts and `pip`/`cargo install` setups):
1. Explicit environment override (`CATDOG_CARTOGRAPHER_BIN` / `CATDOG_MUTATORS_BIN`).
2. Local Cargo workspace build (`target/release` or `target/debug`, picking newest mtime).
3. Executable on `PATH` via `shutil.which(...)`.
4. `~/.cargo/bin/<binary>` fallback.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def _resolve_binary(
    binary_name: str,
    env_var: str,
    repo_root: Path | None = None,
) -> Path:
    override = os.environ.get(env_var, "").strip()
    if override:
        p = Path(override).expanduser()
        if p.exists():
            return p.resolve()

    root = (repo_root or REPO_ROOT).resolve()
    local_candidates = [
        root / "target" / profile / binary_name
        for profile in ("release", "debug")
    ]
    if os.name == "nt":
        local_candidates += [
            root / "target" / profile / f"{binary_name}.exe"
            for profile in ("release", "debug")
        ]
    existing_local = [p for p in local_candidates if p.exists()]
    if existing_local:
        return max(existing_local, key=lambda p: p.stat().st_mtime)

    which_hit = shutil.which(binary_name)
    if which_hit:
        return Path(which_hit).resolve()

    cargo_bin = Path.home() / ".cargo" / "bin" / (f"{binary_name}.exe" if os.name == "nt" else binary_name)
    if cargo_bin.exists():
        return cargo_bin.resolve()

    raise FileNotFoundError(
        f"`{binary_name}` binary not found under `{root / 'target'}`, on PATH, or in `~/.cargo/bin`. "
        f"Build locally with `cargo build --release --locked` or install with "
        f"`cargo install --path crates/{binary_name}`."
    )


def find_cartographer_bin(repo_root: Path | None = None) -> Path:
    return _resolve_binary("catdog-cartographer", "CATDOG_CARTOGRAPHER_BIN", repo_root=repo_root)


def find_mutators_bin(repo_root: Path | None = None) -> Path:
    return _resolve_binary("catdog-mutators", "CATDOG_MUTATORS_BIN", repo_root=repo_root)


def find_mutators_bin_optional(repo_root: Path | None = None) -> Path | None:
    try:
        return find_mutators_bin(repo_root=repo_root)
    except FileNotFoundError:
        return None
