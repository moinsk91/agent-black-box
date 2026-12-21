# ABBX CLI (`abbx-cli` v0.2.0) — Cross-Platform Installation Guide

**Package:** `abbx-cli` (`v0.2.0`) · **Executable:** `abbx` (`python -m abbx_cli`) · **License:** Apache License 2.0

> **CLI vs. Backend Distinction:**
> - **ABBX CLI (`apps/cli`)** is a lightweight, read-only Python terminal client. Installing `abbx-cli` does **not** install or start Docker, PostgreSQL, Neo4j, or the Agent Black Box backend services.
> - **Agent Black Box Backend (`docker-compose.yml`)** is the self-hosted server stack running on `127.0.0.1:3000` (see [`../INSTALLATION_AND_TROUBLESHOOTING.md`](../INSTALLATION_AND_TROUBLESHOOTING.md)).
> - **Never use `sudo pip` or install as `root`.** Always install inside `pipx` or a user-owned Python 3.11+ virtual environment.

---

## 1. Compatibility Matrix (Tested vs. Planned)

| Platform / Distribution | Architecture | Status | Verification Method |
| :--- | :--- | :--- | :--- |
| **Ubuntu LTS** (`ubuntu-latest`) | `x86_64` (`ARM64` pure-Python compatible) | **CI Tested** | GitHub Actions (`Python 3.11, 3.12, 3.13`) |
| **Windows PowerShell** (`windows-latest` & Windows 11) | `x86_64` | **Locally & CI Tested** | Local staging + GitHub Actions (`Python 3.11, 3.12, 3.13`) |
| **macOS** (`macos-latest`) | `ARM64` (Apple Silicon) / `x86_64` | **CI Tested** | GitHub Actions (`Python 3.11, 3.12, 3.13`) |
| **Debian / Kali Linux / Arch Linux / Windows WSL2** | `x86_64`, `ARM64` | **Target Supported (Pure-Python Wheel; Planned Dedicated Distro Testing)** | Standard `pipx` / `python3 -m venv` (PEP 668 compliant — zero system `pip` mutation) |

*Honesty note:* `abbx-cli` and its direct dependencies (`typer`, `rich`, `httpx`) ship universal pure-Python (`py3-none-any`) wheels, making them compatible with `x86_64` and `ARM64` across Debian, Kali Linux, Arch Linux, and Windows WSL2 where Python 3.11+ is installed. Only operating systems executed in CI or local test runs are claimed as directly tested above.

---

## 2. Simplified Auditable Linux & WSL Installer (`scripts/install-cli.sh`)

For Ubuntu, Debian, Kali Linux, Arch Linux, and Windows WSL2, Agent Black Box `v1.1.0` includes an auditable, local-source installer and uninstaller:

```bash
# Inspect planned installation without modifying your system
./scripts/install-cli.sh --dry-run

# Install in user space (auto-selects pipx if available, otherwise ~/.local/share/abbx-cli/venv)
./scripts/install-cli.sh

# Upgrade from a newer local checkout
./scripts/install-cli.sh --upgrade

# Uninstall user-space CLI cleanly (leaves Docker backend & config.toml untouched)
./scripts/uninstall-cli.sh
```

**Installer Safety Guarantees:**
- Never invokes `sudo` and refuses execution as `root` (`UID 0`).
- Installs strictly from local checked-out `./apps/cli` (zero remote `curl | sh` execution).
- Never modifies `~/.bashrc`, `~/.zshrc`, or `~/.profile` unless `--consent-modify-path` is explicitly passed.
- Never modifies firewall rules, DNS settings, or existing Docker containers/volumes.

## 3. Manual Linux Installation Examples (PEP 668 Safe — No `sudo pip`)

Modern Ubuntu (23.04+), Debian (12+), Kali Linux, and Arch Linux enforce **PEP 668 (`externally-managed-environment`)**. Use `pipx` (recommended for global user CLI access) or an isolated `venv`:

### Ubuntu / Debian / Kali Linux / WSL2
```bash
# Install pipx and python3-venv via apt (one-time OS package step)
sudo apt update && sudo apt install -y pipx python3-venv
pipx ensurepath

# Install abbx-cli from a local repository clone (no root required)
git clone https://github.com/moinsk91/agent-black-box.git
cd agent-black-box
pipx install ./apps/cli

# Verify
abbx --help
abbx version
```

### Arch Linux
```bash
sudo pacman -S --needed python python-pipx
pipx ensurepath

git clone https://github.com/moinsk91/agent-black-box.git
cd agent-black-box
pipx install ./apps/cli
abbx version
```

### Isolated Virtual Environment (Any Linux Distro / macOS / WSL2)
```bash
python3 -m venv ~/.venvs/abbx-cli
source ~/.venvs/abbx-cli/bin/activate
python -m pip install --upgrade pip
python -m pip install ./apps/cli

abbx --help
python -m abbx_cli version
```

---

## 3. macOS Installation

```bash
# Using Homebrew pipx
brew install pipx
pipx ensurepath
pipx install ./apps/cli

# Or using an isolated virtual environment
python3 -m venv .venv-abbx
source .venv-abbx/bin/activate
pip install ./apps/cli
abbx version
```

---

## 4. Windows PowerShell Installation

```powershell
python -m venv .venv-abbx
.\.venv-abbx\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install ./apps/cli

abbx --help
python -m abbx_cli version
```

---

## 5. Offline Wheel Installation (Air-Gapped / Security Lab Hosts)

If installing from built release artifacts (`abbx_cli-0.2.0-py3-none-any.whl`) after verifying `SHA256SUMS.txt`:
```bash
sha256sum -c SHA256SUMS.txt
pipx install ./abbx_cli-0.2.0-py3-none-any.whl
```
