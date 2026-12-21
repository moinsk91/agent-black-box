# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Structured CLI exceptions and documented exit codes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

EXIT_OK = 0
EXIT_USAGE_OR_VALIDATION = 2
EXIT_AUTH_ERROR = 3
EXIT_NOT_FOUND = 4
EXIT_NETWORK_OR_UPSTREAM = 5
EXIT_CAPABILITY_UNSUPPORTED = 6
EXIT_EXPORT_CONFLICT = 7


@dataclass
class AbbxError(Exception):
    """Base structured error with machine-readable fields and deterministic exit code."""

    code: str
    message: str
    exit_code: int = EXIT_NETWORK_OR_UPSTREAM
    hint: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": False,
            "error": {
                "code": self.code,
                "message": self.message,
                "exit_code": self.exit_code,
            },
        }
        if self.hint:
            payload["error"]["hint"] = self.hint
        if self.details:
            payload["error"]["details"] = self.details
        return payload
