#!/usr/bin/env bash
# Fast prebuilt release binary installer for CatDog (`catdog-cartographer` & `catdog-mutators`)
# with mandatory SHA-256 verification and automatic `cargo install --locked` fallback.
set -euo pipefail

CATDOG_VERSION="${CATDOG_VERSION:-v5.6.3}"
CATDOG_REPO="${CATDOG_REPO:-steph4n-gh/catdog}"
INSTALL_DIR="${INSTALL_DIR:-${HOME:-/tmp}/.local/bin}"

DRY_RUN=0
FROM_SOURCE=0
OVERRIDE_OS="${CATDOG_OS:-}"
OVERRIDE_ARCH="${CATDOG_ARCH:-}"

usage() {
  cat <<'EOF'
Usage: install-catdog.sh [OPTIONS]

Install CatDog Rust binaries (`catdog-cartographer`, `catdog-mutators`) from
GitHub Releases with SHA-256 checksum verification, falling back to
`cargo install --locked` when a prebuilt archive is unavailable.

Options:
  --version <tag>       Release tag to install (default: $CATDOG_VERSION or v5.6.3)
  --install-dir <dir>   Target binary directory (default: $INSTALL_DIR or $HOME/.local/bin)
  --from-source         Skip prebuilt release download and build with cargo install --locked
  --dry-run             Print detected OS/arch target and release URLs without network calls
  --os <os>             Override detected OS (Linux|Darwin) for testing
  --arch <arch>         Override detected arch (x86_64|arm64) for testing
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --from-source)
      FROM_SOURCE=1
      shift
      ;;
    --version)
      [[ $# -ge 2 ]] || { echo "error: --version requires an argument" >&2; exit 2; }
      CATDOG_VERSION="$2"
      shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo "error: --install-dir requires an argument" >&2; exit 2; }
      INSTALL_DIR="$2"
      shift 2
      ;;
    --os)
      [[ $# -ge 2 ]] || { echo "error: --os requires an argument" >&2; exit 2; }
      OVERRIDE_OS="$2"
      shift 2
      ;;
    --arch)
      [[ $# -ge 2 ]] || { echo "error: --arch requires an argument" >&2; exit 2; }
      OVERRIDE_ARCH="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

detect_target() {
  local raw_os="${OVERRIDE_OS:-$(uname -s)}"
  local raw_arch="${OVERRIDE_ARCH:-$(uname -m)}"
  local os_tag=""
  local arch_tag=""

  case "${raw_os}" in
    Linux|linux)
      os_tag="linux"
      ;;
    Darwin|darwin|macos|macOS)
      os_tag="macos"
      ;;
    *)
      echo "error: unsupported OS: ${raw_os}" >&2
      exit 1
      ;;
  esac

  case "${raw_arch}" in
    x86_64|amd64)
      arch_tag="x86_64"
      ;;
    arm64|aarch64)
      arch_tag="arm64"
      ;;
    *)
      echo "error: unsupported architecture: ${raw_arch}" >&2
      exit 1
      ;;
  esac

  echo "${os_tag}-${arch_tag}"
}

TARGET="$(detect_target)"
PREBUILT_SUPPORTED=1
case "${TARGET}" in
  linux-x86_64|macos-arm64|macos-x86_64)
    PREBUILT_SUPPORTED=1
    ;;
  *)
    PREBUILT_SUPPORTED=0
    ;;
esac

BASE_URL="https://github.com/${CATDOG_REPO}/releases/download/${CATDOG_VERSION}"
ARCHIVE_NAME="catdog-${TARGET}.tar.gz"
ARCHIVE_URL="${BASE_URL}/${ARCHIVE_NAME}"
CHECKSUM_URL="${BASE_URL}/${ARCHIVE_NAME}.sha256"
SOURCE_REPO_URL="https://github.com/${CATDOG_REPO}.git"

if [[ "${DRY_RUN}" -eq 1 ]]; then
  mode="prebuilt"
  if [[ "${FROM_SOURCE}" -eq 1 || "${PREBUILT_SUPPORTED}" -eq 0 ]]; then
    mode="from-source"
  fi
  cat <<EOF
mode=${mode}
version=${CATDOG_VERSION}
target=${TARGET}
install_dir=${INSTALL_DIR}
archive_name=${ARCHIVE_NAME}
archive_url=${ARCHIVE_URL}
checksum_url=${CHECKSUM_URL}
source_repo_url=${SOURCE_REPO_URL}
EOF
  exit 0
fi

verify_sha256() {
  local dir="$1"
  local sha_file="$2"
  local archive_file="$3"
  local raw_digest=""
  raw_digest="$(awk 'NF>=1 {print $1; exit}' "${dir}/${sha_file}")"
  if [[ ! "${raw_digest}" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo "error: invalid SHA-256 checksum file format in ${sha_file}" >&2
    return 1
  fi
  printf '%s  %s\n' "${raw_digest}" "${archive_file}" > "${dir}/${sha_file}.norm"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "${dir}" && sha256sum -c "${sha_file}.norm")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "${dir}" && shasum -a 256 -c "${sha_file}.norm")
  else
    echo "error: neither sha256sum nor shasum is installed" >&2
    return 1
  fi
}

install_from_source() {
  local workdir="$1"
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found on PATH; cannot fall back to source build" >&2
    exit 1
  fi
  if ! command -v git >/dev/null 2>&1; then
    echo "error: git not found on PATH; cannot clone ${SOURCE_REPO_URL}" >&2
    exit 1
  fi
  local src_dir="${workdir}/catdog-src"
  local cargo_root="${workdir}/cargo-root"
  echo "[catdog-install] building from source (${SOURCE_REPO_URL} @ ${CATDOG_VERSION}) via cargo install --locked..."
  if [[ -n "${CATDOG_VERSION}" && "${CATDOG_VERSION}" != "latest" ]]; then
    git clone --depth 1 --branch "${CATDOG_VERSION}" "${SOURCE_REPO_URL}" "${src_dir}"
  else
    git clone --depth 1 "${SOURCE_REPO_URL}" "${src_dir}"
  fi
  cargo install --path "${src_dir}/crates/catdog-cartographer" --locked --root "${cargo_root}"
  cargo install --path "${src_dir}/crates/catdog-mutators" --locked --root "${cargo_root}"
  install -m 0755 "${cargo_root}/bin/catdog-cartographer" "${INSTALL_DIR}/catdog-cartographer"
  install -m 0755 "${cargo_root}/bin/catdog-mutators" "${INSTALL_DIR}/catdog-mutators"
}

mkdir -p "${INSTALL_DIR}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "${WORKDIR}"' EXIT

if [[ "${FROM_SOURCE}" -eq 1 || "${PREBUILT_SUPPORTED}" -eq 0 ]]; then
  install_from_source "${WORKDIR}"
  echo "[catdog-install] installed catdog-cartographer and catdog-mutators into ${INSTALL_DIR}"
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "[catdog-install] curl not found; falling back to cargo install --locked" >&2
  install_from_source "${WORKDIR}"
  echo "[catdog-install] installed catdog-cartographer and catdog-mutators into ${INSTALL_DIR}"
  exit 0
fi

echo "[catdog-install] fetching ${ARCHIVE_URL}..."
if curl -fsSL "${ARCHIVE_URL}" -o "${WORKDIR}/${ARCHIVE_NAME}" && \
   curl -fsSL "${CHECKSUM_URL}" -o "${WORKDIR}/${ARCHIVE_NAME}.sha256"; then
  echo "[catdog-install] verifying SHA-256 checksum..."
  if ! verify_sha256 "${WORKDIR}" "${ARCHIVE_NAME}.sha256" "${ARCHIVE_NAME}"; then
    echo "error: SHA-256 verification failed for ${ARCHIVE_NAME}; aborting install" >&2
    exit 1
  fi
  mkdir -p "${WORKDIR}/extract"
  tar -xzf "${WORKDIR}/${ARCHIVE_NAME}" -C "${WORKDIR}/extract"
  cart_bin="$(find "${WORKDIR}/extract" -maxdepth 3 -type f -name 'catdog-cartographer' | head -n 1 || true)"
  mut_bin="$(find "${WORKDIR}/extract" -maxdepth 3 -type f -name 'catdog-mutators' | head -n 1 || true)"
  if [[ -z "${cart_bin}" || -z "${mut_bin}" ]]; then
    echo "error: release archive ${ARCHIVE_NAME} missing expected binaries" >&2
    exit 1
  fi
  install -m 0755 "${cart_bin}" "${INSTALL_DIR}/catdog-cartographer"
  install -m 0755 "${mut_bin}" "${INSTALL_DIR}/catdog-mutators"
  echo "[catdog-install] verified and installed catdog-cartographer and catdog-mutators into ${INSTALL_DIR}"
else
  echo "[catdog-install] prebuilt release unavailable for ${TARGET} (${CATDOG_VERSION}); falling back to cargo install --locked" >&2
  install_from_source "${WORKDIR}"
  echo "[catdog-install] installed catdog-cartographer and catdog-mutators into ${INSTALL_DIR}"
fi
