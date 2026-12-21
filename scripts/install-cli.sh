#!/usr/bin/env bash
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
#
# ABBX AI — Agent Black Box CLI Local Installer (Ubuntu, Debian, Kali, Arch, Windows WSL)
#
# Safety & Audit Guarantees:
# - Installs ONLY the read-only `abbx` terminal client from local source (`./apps/cli`).
#   Does NOT install, start, modify, or delete the Docker backend stack.
# - NEVER invokes `sudo`, never modifies firewall/DNS/Docker, and never executes remote scripts.
# - NEVER modifies ~/.bashrc, ~/.zshrc, or ~/.profile unless `--consent-modify-path` is passed.
# - Emits zero outbound telemetry (`PIP_DISABLE_PIP_VERSION_CHECK=1`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CLI_SOURCE_DIR="${REPO_ROOT}/apps/cli"

INSTALL_METHOD="auto"
UPGRADE_MODE="false"
DRY_RUN="false"
CONSENT_MODIFY_PATH="false"
VENV_DIR="${ABBX_VENV_DIR:-${HOME}/.local/share/abbx-cli/venv}"
BIN_DIR="${ABBX_BIN_DIR:-${HOME}/.local/bin}"

usage() {
  cat <<'EOF'
ABBX AI — Agent Black Box CLI Installer (abbx-cli)

Usage:
  ./scripts/install-cli.sh [OPTIONS]

Options:
  --method <auto|pipx|venv>   Installation method (default: auto -> prefers pipx, falls back to isolated venv)
  --upgrade                   Upgrade an existing abbx-cli installation from local ./apps/cli
  --venv-dir <PATH>           Target virtual environment directory for venv mode
                              (default: ~/.local/share/abbx-cli/venv)
  --bin-dir <PATH>            Target user binary symlink directory for venv mode
                              (default: ~/.local/bin)
  --consent-modify-path       Explicitly authorize appending BIN_DIR to ~/.profile if missing from PATH
                              (default: never modify shell profile files)
  --dry-run                   Print planned actions and dependency checks without modifying the system
  -h, --help                  Show this help text and exit

Notes:
  - This script installs ONLY the `abbx` CLI client, NOT the Agent Black Box Docker backend stack.
  - Never run with `sudo`; installation stays strictly inside your user home directory.
  - Supported Linux environments: Ubuntu, Debian, Kali Linux, Arch Linux, and Windows WSL2.

Upgrade:
  git pull && ./scripts/install-cli.sh --upgrade

Uninstall:
  ./scripts/uninstall-cli.sh
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --method)
      [[ $# -ge 2 ]] || { echo "[ERROR] --method requires an argument (auto|pipx|venv)" >&2; exit 2; }
      INSTALL_METHOD="$2"
      shift 2
      ;;
    --upgrade)
      UPGRADE_MODE="true"
      shift
      ;;
    --venv-dir)
      [[ $# -ge 2 ]] || { echo "[ERROR] --venv-dir requires a path argument" >&2; exit 2; }
      VENV_DIR="$2"
      shift 2
      ;;
    --bin-dir)
      [[ $# -ge 2 ]] || { echo "[ERROR] --bin-dir requires a path argument" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --consent-modify-path)
      CONSENT_MODIFY_PATH="true"
      shift
      ;;
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1 (run with --help for usage)" >&2
      exit 2
      ;;
  esac
done

if [[ "${INSTALL_METHOD}" != "auto" && "${INSTALL_METHOD}" != "pipx" && "${INSTALL_METHOD}" != "venv" ]]; then
  echo "[ERROR] Invalid --method '${INSTALL_METHOD}'. Choose auto, pipx, or venv." >&2
  exit 2
fi

if [[ "$(id -u)" -eq 0 ]]; then
  echo "[ERROR] Refusing to install abbx-cli as root (UID 0). Run as a regular user without sudo." >&2
  exit 2
fi

if [[ ! -f "${CLI_SOURCE_DIR}/pyproject.toml" ]]; then
  echo "[ERROR] Could not locate local CLI package at: ${CLI_SOURCE_DIR}/pyproject.toml" >&2
  exit 1
fi

echo "======================================================================"
echo "ABBX AI — Agent Black Box CLI Installer (Local Source, User-Space Only)"
echo "Scope: Installs ONLY the read-only 'abbx' CLI (no Docker backend changes)"
echo "======================================================================"

PYTHON_BIN="${ABBX_PYTHON:-}"
if [[ -z "${PYTHON_BIN}" ]]; then
  for candidate in python3 python3.13 python3.12 python3.11; do
    if command -v "${candidate}" >/dev/null 2>&1; then
      if "${candidate}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
        PYTHON_BIN="$(command -v "${candidate}")"
        break
      fi
    fi
  done
fi

if [[ -z "${PYTHON_BIN}" ]]; then
  echo "[ERROR] Python 3.11 or newer is required but was not found on PATH." >&2
  echo "  Ubuntu / Debian / Kali / WSL : Install python3 (>=3.11) and python3-venv via your package manager." >&2
  echo "  Arch Linux                   : Install python (>=3.11) via pacman." >&2
  exit 1
fi

PY_VER="$("${PYTHON_BIN}" -c 'import platform; print(platform.python_version())')"
echo "[OK] Detected Python ${PY_VER} (${PYTHON_BIN})"

SELECTED_METHOD="${INSTALL_METHOD}"
if [[ "${SELECTED_METHOD}" == "auto" ]]; then
  if command -v pipx >/dev/null 2>&1; then
    SELECTED_METHOD="pipx"
  else
    SELECTED_METHOD="venv"
  fi
fi

if [[ "${SELECTED_METHOD}" == "pipx" ]] && ! command -v pipx >/dev/null 2>&1; then
  echo "[ERROR] --method pipx requested, but 'pipx' is not installed on PATH." >&2
  echo "  Hint: Re-run with '--method venv' or install pipx via your OS package manager." >&2
  exit 1
fi

if [[ "${SELECTED_METHOD}" == "venv" ]]; then
  if ! "${PYTHON_BIN}" -c 'import venv, ensurepip' >/dev/null 2>&1; then
    echo "[ERROR] Python 'venv' / 'ensurepip' module is missing for ${PYTHON_BIN}." >&2
    echo "  Ubuntu / Debian / Kali / WSL : Install the 'python3-venv' package, or install 'pipx'." >&2
    exit 1
  fi
fi

echo "[*] Selected installation method : ${SELECTED_METHOD}"
echo "[*] Source package               : ${CLI_SOURCE_DIR}"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[DRY-RUN] Checks passed. No files or directories were modified."
  exit 0
fi

export PIP_DISABLE_PIP_VERSION_CHECK=1
INSTALLED_BIN=""

if [[ "${SELECTED_METHOD}" == "pipx" ]]; then
  if [[ "${UPGRADE_MODE}" == "true" ]]; then
    echo "[*] Upgrading abbx-cli in isolated pipx environment..."
    pipx install --force --python "${PYTHON_BIN}" "${CLI_SOURCE_DIR}"
  else
    echo "[*] Installing abbx-cli in isolated pipx environment..."
    pipx install --python "${PYTHON_BIN}" "${CLI_SOURCE_DIR}"
  fi
  if command -v abbx >/dev/null 2>&1; then
    INSTALLED_BIN="$(command -v abbx)"
  elif [[ -x "${BIN_DIR}/abbx" ]]; then
    INSTALLED_BIN="${BIN_DIR}/abbx"
  fi
else
  mkdir -p "$(dirname "${VENV_DIR}")" "${BIN_DIR}"
  if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
    echo "[*] Creating isolated virtual environment at ${VENV_DIR}..."
    "${PYTHON_BIN}" -m venv "${VENV_DIR}"
  fi
  echo "[*] Installing abbx-cli into ${VENV_DIR}..."
  if [[ "${UPGRADE_MODE}" == "true" ]]; then
    "${VENV_DIR}/bin/pip" install --no-input --upgrade "${CLI_SOURCE_DIR}"
  else
    "${VENV_DIR}/bin/pip" install --no-input "${CLI_SOURCE_DIR}"
  fi
  ln -sfn "${VENV_DIR}/bin/abbx" "${BIN_DIR}/abbx"
  INSTALLED_BIN="${BIN_DIR}/abbx"
fi

if [[ -z "${INSTALLED_BIN}" || ! -x "${INSTALLED_BIN}" ]]; then
  echo "[ERROR] Installation completed but executable 'abbx' could not be verified." >&2
  exit 1
fi

echo "[*] Verifying installed CLI binary (${INSTALLED_BIN})..."
VER_OUT="$("${INSTALLED_BIN}" --version)"
"${INSTALLED_BIN}" --help >/dev/null
echo "[OK] Verified: ${VER_OUT}"

case ":${PATH}:" in
  *":$(dirname "${INSTALLED_BIN}"):"*)
    echo "[OK] $(dirname "${INSTALLED_BIN}") is already in your PATH."
    ;;
  *)
    TARGET_BIN_DIR="$(dirname "${INSTALLED_BIN}")"
    if [[ "${CONSENT_MODIFY_PATH}" == "true" ]]; then
      PROFILE_FILE="${HOME}/.profile"
      MARKER="# Added by ABBX CLI installer (explicit --consent-modify-path)"
      if [[ ! -f "${PROFILE_FILE}" ]] || ! grep -Fq "${TARGET_BIN_DIR}" "${PROFILE_FILE}"; then
        {
          echo ""
          echo "${MARKER}"
          echo "export PATH=\"${TARGET_BIN_DIR}:\$PATH\""
        } >> "${PROFILE_FILE}"
        echo "[OK] Added ${TARGET_BIN_DIR} to ${PROFILE_FILE} (explicit consent provided)."
      fi
    else
      echo "[NOTICE] ${TARGET_BIN_DIR} is not currently on your PATH (shell profiles were NOT modified)."
      echo "         Add it for your current session with:"
      echo "           export PATH=\"${TARGET_BIN_DIR}:\$PATH\""
    fi
    ;;
esac

echo ""
echo "Next steps:"
echo "  1. Initialize safe config : ${INSTALLED_BIN} init"
echo "  2. Set operator read token: export ABBX_OPERATOR_TOKEN=operator_dev_readonly"
echo "  3. Check backend status   : ${INSTALLED_BIN} status"
echo "  4. Upgrade later          : ./scripts/install-cli.sh --upgrade"
echo "  5. Uninstall anytime      : ./scripts/uninstall-cli.sh"
