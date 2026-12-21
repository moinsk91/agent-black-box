# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Typed exceptions for the ABBX Python Runtime Defense SDK (v0.1.0)."""

from __future__ import annotations


class AbbxDefenseError(RuntimeError):
    """Base exception for ABBX Runtime Defense SDK errors."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class ContractValidationError(AbbxDefenseError):
    """Raised when a cross-language v1.3 contract payload is malformed, oversized, or uses an unsupported version."""


class PolicyBlockedError(AbbxDefenseError):
    """Raised in controlled synthetic active enforcement when a tool action is denied before execution."""

    def __init__(
        self,
        message: str,
        *,
        decision_id: str | None = None,
        reason_codes: tuple[str, ...] = (),
        journal_id: str | None = None,
    ) -> None:
        super().__init__("ABBX_POLICY_BLOCKED", message)
        self.decision_id = decision_id
        self.reason_codes = reason_codes
        self.journal_id = journal_id


class ApprovalRequiredError(AbbxDefenseError):
    """Raised when an action is held pending OIDC human approval."""

    def __init__(
        self,
        message: str,
        *,
        approval_id: str,
        decision_id: str | None = None,
        action_fingerprint_sha256: str = "",
        reason_codes: tuple[str, ...] = (),
    ) -> None:
        super().__init__("ABBX_APPROVAL_REQUIRED", message)
        self.approval_id = approval_id
        self.decision_id = decision_id
        self.action_fingerprint_sha256 = action_fingerprint_sha256
        self.reason_codes = reason_codes


class LeaseValidationError(AbbxDefenseError):
    """Raised when single-use execution lease consumption fails or detects TOCTOU mismatch."""


class GatewayTransportError(AbbxDefenseError):
    """Raised when communication with the ABBX Runtime Defense Gateway fails or times out."""
