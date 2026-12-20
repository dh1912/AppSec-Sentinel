"""WebAuthn / Passkey interface specification alongside TOTP.

Design-only contract (see docs/WEBAUTHN_DESIGN.md). No external webauthn library
is required until operators enable passwordless/security-key MFA in production.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable


@dataclass(frozen=True)
class WebAuthnCredentialRecord:
    """Persistent public-key credential metadata stored per user account."""

    credential_id: str
    username: str
    public_key_cose_b64: str
    sign_count: int
    transports: tuple[str, ...] = ()
    nickname: str = ""
    created_at: datetime | None = None
    last_used_at: datetime | None = None


@dataclass(frozen=True)
class WebAuthnChallenge:
    """Short-lived single-use registration or authentication challenge (stored in Redis)."""

    challenge_b64url: str
    username: str
    purpose: str  # "register" | "authenticate"
    rp_id: str
    origin: str
    ttl_seconds: int = 120


@dataclass(frozen=True)
class WebAuthnVerificationResult:
    ok: bool
    credential_id: str | None = None
    new_sign_count: int | None = None
    error: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)


@runtime_checkable
class WebAuthnProvider(Protocol):
    """Protocol for pluggable FIDO2/WebAuthn verification engines (e.g., py_webauthn)."""

    def begin_registration(
        self,
        username: str,
        display_name: str,
        existing_credential_ids: list[str],
        rp_id: str,
        origin: str,
    ) -> tuple[dict, WebAuthnChallenge]:
        ...

    def finish_registration(
        self,
        challenge: WebAuthnChallenge,
        attestation_response: dict,
    ) -> tuple[WebAuthnVerificationResult, WebAuthnCredentialRecord | None]:
        ...

    def begin_authentication(
        self,
        username: str,
        allowed_credential_ids: list[str],
        rp_id: str,
        origin: str,
    ) -> tuple[dict, WebAuthnChallenge]:
        ...

    def finish_authentication(
        self,
        challenge: WebAuthnChallenge,
        credential: WebAuthnCredentialRecord,
        assertion_response: dict,
    ) -> WebAuthnVerificationResult:
        ...
