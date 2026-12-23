from __future__ import annotations

import base64
import io
import secrets
import time

import pyotp
import qrcode

from app.services.encryption_service import (
    decrypt_bytes,
    encrypt_bytes,
    hash_password,
    verify_password,
)

TOTP_INTERVAL_SECONDS = 30
TOTP_WINDOW_STEPS = 1
RECOVERY_CODE_COUNT = 10


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def encrypt_totp_secret(secret: str, vault_key: bytes) -> tuple[bytes, bytes]:
    return encrypt_bytes(secret.encode("utf-8"), vault_key)


def decrypt_totp_secret(
    encrypted_secret: bytes, nonce: bytes, vault_key: bytes
) -> str:
    return decrypt_bytes(encrypted_secret, nonce, vault_key).decode("utf-8")


def generate_qr_base64(secret: str, username: str) -> str:
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="Vaultify",
    )
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def verify_totp_code(
    secret: str, code: str, last_used_step: int | None = None
) -> tuple[bool, int | None]:
    normalized_code = code.strip()
    if len(normalized_code) != 6 or not normalized_code.isdigit():
        return False, None

    current_step = int(time.time() // TOTP_INTERVAL_SECONDS)
    for offset in (0, -TOTP_WINDOW_STEPS, TOTP_WINDOW_STEPS):
        matched_step = current_step + offset
        if matched_step < 0 or (
            last_used_step is not None and matched_step <= last_used_step
        ):
            continue
        expected_code = pyotp.TOTP(secret).at(matched_step * TOTP_INTERVAL_SECONDS)
        if secrets.compare_digest(normalized_code, expected_code):
            return True, matched_step
    return False, None


def generate_recovery_codes() -> tuple[list[str], list[str]]:
    plaintext_codes = [
        "-".join(secrets.token_hex(2) for _ in range(4))
        for _ in range(RECOVERY_CODE_COUNT)
    ]
    hashed_codes = [hash_password(code) for code in plaintext_codes]
    return plaintext_codes, hashed_codes


def verify_recovery_code(code: str, code_hash: str) -> bool:
    return verify_password(code.strip(), code_hash)
