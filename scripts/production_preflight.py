from __future__ import annotations

import argparse
import os
import re
import stat
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PRODUCTION_COMPOSE = ROOT / "docker-compose.production.yml"

TLS_IDENTITIES: dict[str, tuple[int, int]] = {
    "api": (10001, 10001),
    "graph-builder": (10001, 10001),
    "detection-engine": (10001, 10001),
    "incident-engine": (10001, 10001),
    "normalizer": (10001, 10001),
    "collector": (10001, 10001),
    "accounting-backend": (10001, 10001),
    "accounting-mcp": (10001, 10001),
    "demo-finance": (10001, 10001),
    "swarm-engine": (10001, 10001),
    "prometheus": (65534, 65534),
    "alertmanager": (65534, 65534),
    "grafana": (472, 0),
    "ingress": (101, 101),
    "postgres": (70, 70),
    "rate-limit": (10001, 10001),
}

PROMETHEUS_SECRET_FILES: dict[str, tuple[str, int, int]] = {
    "prometheus_internal_service_token": (
        "ABB_INTERNAL_SERVICE_TOKEN_PROMETHEUS",
        65534,
        65534,
    ),
    "prometheus_tenant_id": (
        "ABB_TENANT_ID",
        65534,
        65534,
    ),
}

_PLACEHOLDER_PARTS = (
    "change_me",
    "changeme",
    "replace-with",
    "replace_with",
    "example-secret",
)


def _parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}

    if not path.exists():
        return values

    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()

        if not line or line.startswith("#") or "=" not in line:
            continue

        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip()

        if value.startswith(("'", '"')) and value.endswith(("'", '"')) and len(value) >= 2:
            value = value[1:-1]

        values[name] = value

    return values


def _merged_environment(env_file: Path) -> dict[str, str]:
    values = _parse_env_file(env_file)

    for name, value in os.environ.items():
        values[name] = value

    return values


def _required_environment_names() -> list[str]:
    text = PRODUCTION_COMPOSE.read_text(encoding="utf-8")
    return sorted(set(re.findall(r"\$\{([A-Z][A-Z0-9_]*):\?[^}]*\}", text)))


def _looks_placeholder(value: str) -> bool:
    lowered = value.strip().lower()

    if not lowered:
        return True

    return any(part in lowered for part in _PLACEHOLDER_PARTS)


def _identity_can_read(path: Path, uid: int, gid: int) -> bool:
    info = path.stat()
    mode = stat.S_IMODE(info.st_mode)

    if info.st_uid == uid and mode & stat.S_IRUSR:
        return True

    if info.st_gid == gid and mode & stat.S_IRGRP:
        return True

    if mode & stat.S_IROTH:
        return True

    return False


def _check_nonempty_file(path: Path, label: str, errors: list[str]) -> None:
    if not path.is_file():
        errors.append(f"{label} missing: {path}")
        return

    if path.stat().st_size <= 0:
        errors.append(f"{label} is empty: {path}")


def run_preflight(env_file: Path) -> int:
    errors: list[str] = []
    warnings: list[str] = []

    if not PRODUCTION_COMPOSE.is_file():
        errors.append(f"Production compose missing: {PRODUCTION_COMPOSE}")
        required_names: list[str] = []
    else:
        required_names = _required_environment_names()

    environment = _merged_environment(env_file)

    for name in required_names:
        value = environment.get(name, "")

        if _looks_placeholder(value):
            errors.append(f"Required production variable is missing or placeholder: {name}")

    tls_raw = environment.get("ABB_TLS_ROOT_HOST_PATH", "").strip()

    ingress_hostname = environment.get(
        "ABB_INGRESS_HOSTNAME", ""
    ).strip()

    if _looks_placeholder(ingress_hostname):
        errors.append(
            "ABB_INGRESS_HOSTNAME is missing or placeholder"
        )

    if _looks_placeholder(tls_raw):
        errors.append("ABB_TLS_ROOT_HOST_PATH is missing or placeholder")
        tls_root = None
    else:
        tls_root = Path(
            os.path.expandvars(
                os.path.expanduser(tls_raw)
            )
        ).resolve()

        if not tls_root.is_dir():
            errors.append(f"TLS root directory does not exist: {tls_root}")
        else:
            try:
                tls_root.relative_to(ROOT.resolve())
            except ValueError:
                pass
            else:
                errors.append(
                    "TLS root must be outside the project source tree"
                )

    if tls_root is not None and tls_root.is_dir():
        ca_file = tls_root / "ca.pem"
        _check_nonempty_file(ca_file, "CA certificate", errors)

        for service, (uid, gid) in TLS_IDENTITIES.items():
            cert_file = tls_root / f"{service}.crt"
            key_file = tls_root / f"{service}.key"

            _check_nonempty_file(
                cert_file,
                f"{service} certificate",
                errors,
            )
            _check_nonempty_file(
                key_file,
                f"{service} private key",
                errors,
            )

            if (
                service == "ingress"
                and cert_file.is_file()
                and not _looks_placeholder(ingress_hostname)
            ):
                try:
                    import ipaddress
                    import ssl

                    decoded = ssl._ssl._test_decode_cert(
                        str(cert_file)
                    )

                    san_entries = set(
                        decoded.get(
                            "subjectAltName",
                            (),
                        )
                    )

                    try:
                        ipaddress.ip_address(
                            ingress_hostname
                        )
                    except ValueError:
                        expected_san = (
                            "DNS",
                            ingress_hostname,
                        )
                    else:
                        expected_san = (
                            "IP Address",
                            ingress_hostname,
                        )

                    if expected_san not in san_entries:
                        errors.append(
                            "ingress certificate SAN does not contain "
                            f"ABB_INGRESS_HOSTNAME={ingress_hostname}"
                        )
                except Exception as exc:
                    errors.append(
                        "Unable to validate ingress certificate SAN: "
                        f"{exc}"
                    )

            if os.name != "nt":
                if cert_file.is_file() and not _identity_can_read(
                    cert_file,
                    uid,
                    gid,
                ):
                    errors.append(
                        f"{service} certificate is not readable by "
                        f"container identity {uid}:{gid}: {cert_file}"
                    )

                if key_file.is_file():
                    mode = stat.S_IMODE(key_file.stat().st_mode)

                    if mode & (
                        stat.S_IWGRP
                        | stat.S_IXGRP
                        | stat.S_IRWXO
                    ):
                        errors.append(
                            f"{service} private key permissions are too broad "
                            f"(mode {mode:04o}): {key_file}"
                        )

                    if not _identity_can_read(
                        key_file,
                        uid,
                        gid,
                    ):
                        errors.append(
                            f"{service} private key is not readable by "
                            f"container identity {uid}:{gid}: {key_file}"
                        )

        if os.name == "nt":
            warnings.append(
                "Windows host detected: file existence was checked, but Linux "
                "bind-mount UID/GID readability cannot be proven here. "
                "Rerun this preflight on the Linux deployment host."
            )

    secret_root_raw = environment.get(
        "ABB_SECRET_ROOT_HOST_PATH",
        "",
    ).strip()

    if _looks_placeholder(secret_root_raw):
        errors.append(
            "ABB_SECRET_ROOT_HOST_PATH is missing or placeholder"
        )
        secret_root = None
    else:
        secret_root = Path(
            os.path.expandvars(
                os.path.expanduser(secret_root_raw)
            )
        ).resolve()

        if not secret_root.is_dir():
            errors.append(
                f"Secret root directory does not exist: {secret_root}"
            )
        else:
            try:
                secret_root.relative_to(ROOT.resolve())
            except ValueError:
                pass
            else:
                errors.append(
                    "Secret root must be outside the project source tree"
                )

    if secret_root is not None and secret_root.is_dir():
        for filename, (env_name, uid, gid) in PROMETHEUS_SECRET_FILES.items():
            secret_file = secret_root / filename

            _check_nonempty_file(
                secret_file,
                f"Prometheus secret file {filename}",
                errors,
            )

            if not secret_file.is_file():
                continue

            try:
                file_value = secret_file.read_text(
                    encoding="utf-8"
                ).rstrip("\r\n")
            except UnicodeDecodeError:
                errors.append(
                    f"Prometheus secret file is not valid UTF-8: {secret_file}"
                )
                continue

            expected_value = environment.get(env_name, "")

            if file_value != expected_value:
                errors.append(
                    f"Prometheus secret file {filename} does not match {env_name}"
                )

            if os.name != "nt":
                mode = stat.S_IMODE(secret_file.stat().st_mode)

                if mode & (
                    stat.S_IWGRP
                    | stat.S_IXGRP
                    | stat.S_IRWXO
                ):
                    errors.append(
                        f"Prometheus secret permissions are too broad "
                        f"(mode {mode:04o}): {secret_file}"
                    )

                if not _identity_can_read(
                    secret_file,
                    uid,
                    gid,
                ):
                    errors.append(
                        f"Prometheus secret is not readable by "
                        f"container identity {uid}:{gid}: {secret_file}"
                    )

        if os.name == "nt":
            warnings.append(
                "Windows host detected: Prometheus secret file existence and "
                "value matching were checked, but Linux bind-mount UID/GID "
                "readability cannot be proven here. Rerun this preflight on "
                "the Linux deployment host."
            )
    for warning in warnings:
        print(f"WARNING: {warning}")

    if errors:
        print("PRODUCTION_PREFLIGHT_FAIL")

        for error in errors:
            print(f"ERROR: {error}")

        return 1

    print("PRODUCTION_PREFLIGHT_PASS")
    print(f"RequiredEnvironmentVariables={len(required_names)}")
    print(f"TLSServerIdentities={len(TLS_IDENTITIES)}")
    print("PrivateKeyContentsPrinted=False")
    print(f"FileBackedPrometheusSecrets={len(PROMETHEUS_SECRET_FILES)}")
    print("SecretContentsPrinted=False")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Agent Black Box production environment and TLS deployment "
            "preconditions without printing secret values."
        )
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=ROOT / ".env.production",
        help=(
            "Production environment file. Process environment variables override "
            "values from this file."
        ),
    )

    args = parser.parse_args()
    return run_preflight(args.env_file)


if __name__ == "__main__":
    sys.exit(main())