# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Tests for configuration validation, cross-platform paths, authentication, redaction, and terminal safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from abbx_cli.auth import resolve_auth_credentials
from abbx_cli.config import (
    default_config_dir,
    load_cli_config,
    validate_base_url,
    validate_identifier,
    write_initial_config,
)
from abbx_cli.errors import EXIT_AUTH_ERROR, EXIT_USAGE_OR_VALIDATION, AbbxError
from abbx_cli.output import redact_record, safe_rich_cell, sanitize_terminal_text


def test_cross_platform_config_directories() -> None:
    linux_dir = default_config_dir({}, platform_name="linux")
    assert linux_dir.parts[-2:] == (".config", "abbx")

    xdg_dir = default_config_dir({"XDG_CONFIG_HOME": "/tmp/custom-xdg"}, platform_name="linux")
    assert xdg_dir.as_posix().endswith("/custom-xdg/abbx")

    mac_dir = default_config_dir({}, platform_name="darwin")
    assert mac_dir.parts[-3:] == ("Library", "Application Support", "abbx")

    win_dir = default_config_dir({"APPDATA": r"C:\Users\alice\AppData\Roaming"}, platform_name="win32")
    assert win_dir.name == "abbx"


def test_validate_base_url_blocks_remote_plaintext_and_embedded_creds() -> None:
    assert validate_base_url("http://127.0.0.1:3000/") == "http://127.0.0.1:3000"
    assert validate_base_url("http://localhost:3000") == "http://localhost:3000"
    assert validate_base_url("https://app.example.com/") == "https://app.example.com"

    with pytest.raises(AbbxError) as exc:
        validate_base_url("http://remote-host.example.com:3000")
    assert exc.value.code == "insecure_remote_http_forbidden"
    assert exc.value.exit_code == EXIT_USAGE_OR_VALIDATION

    with pytest.raises(AbbxError) as exc_cred:
        validate_base_url("https://user:secret@app.example.com")
    assert exc_cred.value.code == "credentials_in_url_forbidden"


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "../etc/passwd",
        "run/../../secret",
        r"run\..\secret",
        "run\x00null",
        "-leading-hyphen",
        "bad space",
        "semi;colon",
        "a" * 130,
    ],
)
def test_validate_identifier_rejects_injection_and_traversal(bad_id: str) -> None:
    with pytest.raises(AbbxError) as exc:
        validate_identifier(bad_id, field_name="run_id")
    assert exc.value.code == "invalid_identifier"
    assert exc.value.exit_code == EXIT_USAGE_OR_VALIDATION


def test_config_init_overwrite_guard_and_secret_rejection(tmp_path: Path) -> None:
    cfg_path = tmp_path / "abbx" / "config.toml"
    write_initial_config(cfg_path, base_url="http://127.0.0.1:3000", force=False)
    assert cfg_path.is_file()

    # Refuses overwrite without --force
    with pytest.raises(AbbxError) as exc:
        write_initial_config(cfg_path, force=False)
    assert exc.value.code == "config_already_exists"

    # Rejects secret keys stored in config.toml
    cfg_path.write_text('[abbx]\nbase_url = "http://127.0.0.1:3000"\nbearer_token = "leak"\n', encoding="utf-8")
    with pytest.raises(AbbxError) as exc_sec:
        load_cli_config(config_path=cfg_path, env={})
    assert exc_sec.value.code == "secret_in_config_forbidden"


def test_auth_rejects_internal_service_tokens_and_plaintext_remote_headers() -> None:
    # Reject reuse of privileged internal service tokens
    for forbidden in ("service_dev_dashboard", "service_dev_api", "collector_dev", "demo_reset_dev"):
        with pytest.raises(AbbxError) as exc:
            resolve_auth_credentials({"ABBX_BEARER_TOKEN": forbidden})
        assert exc.value.code == "forbidden_internal_service_credential"
        assert exc.value.exit_code == EXIT_AUTH_ERROR

    creds = resolve_auth_credentials(
        {
            "ABBX_BEARER_TOKEN": "op_live_" + ("x" * 32),
            "ABBX_CF_ACCESS_JWT": ".".join(("eyJhbGciOiJSUzI1NiJ9", "e30", "c2ln")),
        }
    )
    # Redacted repr and summary never leak the raw secret
    assert "op_live_" not in repr(creds)
    assert "eyJhbGci" not in repr(creds)
    assert creds.redacted_summary()["bearer_token"] == "[SET (redacted)]"

    # Refuses to send auth headers over plaintext HTTP to remote host
    with pytest.raises(AbbxError) as exc_http:
        creds.build_headers("http://gateway.example.com/api/dashboard")
    assert exc_http.value.code == "insecure_remote_auth_transport"

    # Allows HTTPS remote host and loopback HTTP SSH tunnel
    https_headers = creds.build_headers("https://gateway.example.com/api/dashboard")
    assert https_headers["Authorization"].startswith("Bearer op_live_")
    assert https_headers["Cf-Access-Jwt-Assertion"].startswith("eyJhbGci")
    assert "Cf-Access-Authenticated-User-Email" not in https_headers


def test_terminal_escape_and_rich_markup_injection_sanitized() -> None:
    malicious = "agent_1\x1b[31m\x1b]0;TITLE_HIJACK\x07\x00[bold red]FAKE_CRITICAL[/bold red]"
    plain = sanitize_terminal_text(malicious)
    assert "\x1b" not in plain
    assert "\x07" not in plain
    assert "\x00" not in plain
    assert "TITLE_HIJACK" not in plain  # OSC payload stripped completely!

    rich_safe = safe_rich_cell(malicious)
    assert r"\[bold red]" in rich_safe

    redacted = redact_record(
        {
            "Authorization": "Bearer topsecret",
            "secret_bundle": {"nested_dict_does_not_crash": True},
            "transfer_authorization": {"authorization_status_by_transfer": {"t1": "authorized"}},
            "raw_secret_present": False,
            "nested": {"service_token": "secret123", "safe": "ok\x1b[2J"},
        }
    )
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["secret_bundle"] == "[REDACTED]"
    assert redacted["transfer_authorization"]["authorization_status_by_transfer"]["t1"] == "authorized"
    assert redacted["raw_secret_present"] is False
    assert redacted["nested"]["service_token"] == "[REDACTED]"
    assert "\x1b" not in redacted["nested"]["safe"]
