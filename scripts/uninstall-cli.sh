#!/usr/bin/env bash
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
#
# ABBX AI — Agent Black Box CLI Uninstaller (Ubuntu, Debian, Kali, Arch, Windows WSL)
#
# Safety Guarantees:
# - Removes ONLY the user-space `abbx-cli` package/venv and symlink.
# - NEVER invokes `sudo`, never touches Docker containers/volumes, and preserves user
#   configuration (`~/.config/abbx/config.toml`) unless `--purge-config` is explicitly passed.

set -euo pipefail

PURGE_CONFIG="false"
DRY_RUN="false"
VENV_DIR="${ABBX_VENV_DIR:-${HOME}/.local/share/abbx-cli/venv}"
BIN_DIR="${ABBX_BIN_DIR:-${HOME}/.local/bin}"
CONFIG_DIR="${ABBX_CONFIG_DIR:-${XDG_CONFIG_HOME:-${HOME}/.config}/abbx}"

usage() {
  cat <<'EOF'
ABBX AI — Agent Black Box CLI Uninstaller

Usage:
  ./scripts/uninstall-cli.sh [OPTIONS]

Options:
  --venv-dir <PATH>   Virtual environment directory to remove (default: ~/.local/share/abbx-cli/venv)
  --bin-dir <PATH>    Binary symlink directory to clean (default: ~/.local/bin)
  --purge-config      Also remove user CLI configuration file (~/.config/abbx/config.toml)
  --dry-run           Show what would be removed without deleting files
  -h, --help          Show this help text and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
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
    --purge-config)
      PURGE_CONFIG="true"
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

if [[ "$(id -u)" -eq 0 ]]; then
  echo "[ERROR] Refusing to run uninstall-cli.sh as root (UID 0). Run as your regular user without sudo." >&2
  exit 2
fi

REMOVED_ANY="false"

if command -v pipx >/dev/null 2>&1 && pipx list 2>/dev/null | grep -Fq "abbx-cli"; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would uninstall pipx package 'abbx-cli'"
  else
    echo "[*] Uninstalling pipx package 'abbx-cli'..."
    pipx uninstall abbx-cli
  fi
  REMOVED_ANY="true"
fi

if [[ -L "${BIN_DIR}/abbx" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would remove symlink ${BIN_DIR}/abbx"
  else
    rm -f "${BIN_DIR}/abbx"
    echo "[OK] Removed symlink ${BIN_DIR}/abbx"
  fi
  REMOVED_ANY="true"
fi

if [[ -d "${VENV_DIR}" && -f "${VENV_DIR}/pyvenv.cfg" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would remove isolated virtual environment ${VENV_DIR}"
  else
    rm -rf "${VENV_DIR}"
    rmdir "$(dirname "${VENV_DIR}")" 2>/dev/null || true
    echo "[OK] Removed isolated virtual environment ${VENV_DIR}"
  fi
  REMOVED_ANY="true"
fi

if [[ "${PURGE_CONFIG}" == "true" && -f "${CONFIG_DIR}/config.toml" ]]; then
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[DRY-RUN] Would remove ${CONFIG_DIR}/config.toml"
  else
    rm -f "${CONFIG_DIR}/config.toml"
    rmdir "${CONFIG_DIR}" 2>/dev/null || true
    echo "[OK] Removed user configuration ${CONFIG_DIR}/config.toml"
  fi
  REMOVED_ANY="true"
fi

if [[ "${REMOVED_ANY}" == "false" ]]; then
  echo "[*] No active abbx-cli user installation found."
else
  echo "[OK] ABBX CLI uninstall complete (Docker backend and shell profiles untouched)."
fi
