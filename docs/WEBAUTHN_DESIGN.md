# WebAuthn / Passkey Design (Alongside TOTP)

AppSec Sentinel currently enforces password + optional/required TOTP (RFC 6238, Fernet-encrypted at rest with `MultiFernet` key rotation and single-use recovery codes).

This document defines the rollout architecture for adding FIDO2/WebAuthn hardware keys and passkeys as a phishing-resistant second factor alongside TOTP.

## Interface & Data Model

The Python contract lives in `backend/app/core/webauthn.py`:

- `WebAuthnCredentialRecord`: `credential_id`, `username`, `public_key_cose_b64`, `sign_count`, `transports`, `nickname`, `created_at`, `last_used_at`.
- `WebAuthnChallenge`: single-use short-lived challenge (`ttl_seconds=120`) stored in Redis with `GETDEL` atomic consumption (matching our BFF nonce and WS ticket pattern).
- `WebAuthnProvider` (`Protocol`): pluggable verification boundary so `py_webauthn` / `webauthn` can be added as an optional dependency without coupling core auth code.

## Planned Endpoints

- `POST /api/v1/auth/webauthn/register/begin` (authenticated, requires recent password/TOTP step-up)
- `POST /api/v1/auth/webauthn/register/finish` (authenticated, persists credential + audit log)
- `POST /api/v1/auth/webauthn/login/begin` (returns assertion options for user)
- `POST /api/v1/auth/webauthn/login/finish` (verifies signature, monotonic `sign_count` check to detect cloned authenticators, issues bearer token)
- `DELETE /api/v1/auth/webauthn/{credential_id}` (admin or owning user, prevents removing last active MFA factor when `REQUIRE_2FA=true`)

## Security Controls

1. `rp_id` and `origin` strictly pinned from server config (never trusted from request headers).
2. Challenges consumed atomically in Redis (`GETDEL`) and rejected fail-closed (`503`) if Redis is unavailable.
3. Enforce strictly increasing `sign_count` when non-zero; log `SecurityEvent` and lock credential on regression.
4. Keep TOTP + recovery codes available as fallback during phased rollout.
