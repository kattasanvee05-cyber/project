from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidTag

from app.services.encryption_service import (
    decrypt_bytes,
    decrypt_record,
    derive_kek,
    encrypt_bytes,
    encrypt_record,
    unwrap_vault_key,
)

BACKUP_FORMAT_VERSION = 2
BACKUP_FILENAME_PATTERN = re.compile(r"^vault_backup_\d{8}T\d{6}Z\.vault$")


class CloudBackupError(Exception):
    """Safe, user-facing error raised when cloud backup or restore fails."""


def validate_backup_filename(filename: str) -> str:
    """Validate backup filename strictly to prevent path traversal."""
    if not filename or not BACKUP_FILENAME_PATTERN.match(filename):
        raise CloudBackupError("Invalid backup filename.")
    return filename


def generate_backup_filename(now: datetime | None = None) -> str:
    """Generate a timestamped backup filename matching the strict regex."""
    ts = now or datetime.now(timezone.utc)
    return f"vault_backup_{ts.strftime('%Y%m%dT%H%M%SZ')}.vault"


def _compute_payload_checksum(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over canonical JSON of the backup payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def build_vault_bundle(
    vault_key_row: dict[str, Any],
    credential_rows: list[dict[str, Any]],
    current_vault_key: bytes,
) -> tuple[bytes, str]:
    """Build an AES-GCM-encrypted .vault bundle with a SHA-256 inner checksum.

    The outer envelope contains no credential metadata or unencrypted key material.
    """
    kdf_params = (
        json.loads(vault_key_row["kdf_params"])
        if isinstance(vault_key_row["kdf_params"], str)
        else vault_key_row["kdf_params"]
    )
    payload: dict[str, Any] = {
        "format_version": BACKUP_FORMAT_VERSION,
        "kdf_salt": base64.b64encode(vault_key_row["kdf_salt"]).decode("ascii"),
        "kdf_params": kdf_params,
        "wrapped_vault_key": base64.b64encode(vault_key_row["wrapped_vault_key"]).decode("ascii"),
        "wrap_nonce": base64.b64encode(vault_key_row["wrap_nonce"]).decode("ascii"),
        "credentials": [
            {
                "encrypted_record": base64.b64encode(row["encrypted_record"]).decode("ascii"),
                "nonce": base64.b64encode(row["nonce"]).decode("ascii"),
            }
            for row in credential_rows
        ],
    }
    checksum = _compute_payload_checksum(payload)
    bundle = dict(payload)
    bundle["checksum_sha256"] = checksum
    inner_bytes = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ciphertext, nonce = encrypt_bytes(inner_bytes, current_vault_key)
    envelope = {
        "format_version": BACKUP_FORMAT_VERSION,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    bundle_bytes = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return bundle_bytes, checksum


def parse_and_decrypt_bundle(
    bundle_bytes: bytes,
    backup_master_password: str,
    current_vault_key: bytes,
) -> list[tuple[bytes, bytes]]:
    """Verify checksum, format version, and GCM tags, then re-encrypt under current_vault_key.

    Returns a list of (encrypted_record, nonce) tuples ready for atomic DB replacement.
    """
    try:
        envelope = json.loads(bundle_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudBackupError("Backup file is corrupted or unreadable.") from exc

    if not isinstance(envelope, dict) or envelope.get("format_version") != BACKUP_FORMAT_VERSION:
        raise CloudBackupError("Unsupported backup format version.")

    try:
        outer_nonce = base64.b64decode(envelope["nonce"], validate=True)
        outer_ciphertext = base64.b64decode(envelope["ciphertext"], validate=True)
        inner_bytes = decrypt_bytes(outer_ciphertext, outer_nonce, current_vault_key)
        bundle = json.loads(inner_bytes.decode("utf-8"))
    except (InvalidTag, binascii.Error, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise CloudBackupError("Backup encryption authentication failed or its contents are corrupted.") from exc

    if not isinstance(bundle, dict):
        raise CloudBackupError("Invalid backup bundle structure.")
    if bundle.get("format_version") != BACKUP_FORMAT_VERSION:
        raise CloudBackupError("Unsupported backup format version.")

    expected_checksum = bundle.get("checksum_sha256")
    if not isinstance(expected_checksum, str) or not expected_checksum:
        raise CloudBackupError("Backup checksum is missing.")

    payload_keys = (
        "format_version",
        "kdf_salt",
        "kdf_params",
        "wrapped_vault_key",
        "wrap_nonce",
        "credentials",
    )
    if any(k not in bundle for k in payload_keys):
        raise CloudBackupError("Backup bundle is missing required fields.")

    payload = {k: bundle[k] for k in payload_keys}
    actual_checksum = _compute_payload_checksum(payload)
    if not secrets.compare_digest(actual_checksum, expected_checksum):
        raise CloudBackupError("Backup integrity check failed (checksum mismatch).")

    try:
        kdf_salt = base64.b64decode(bundle["kdf_salt"], validate=True)
        wrapped_vault_key = base64.b64decode(bundle["wrapped_vault_key"], validate=True)
        wrap_nonce = base64.b64decode(bundle["wrap_nonce"], validate=True)
    except (binascii.Error, TypeError, ValueError) as exc:
        raise CloudBackupError("Backup key metadata is corrupted.") from exc

    try:
        backup_kek = derive_kek(backup_master_password, kdf_salt, bundle["kdf_params"])
        backup_vault_key = unwrap_vault_key(wrapped_vault_key, wrap_nonce, backup_kek)
    except (InvalidTag, ValueError) as exc:
        raise CloudBackupError(
            "Unable to decrypt backup with the provided master password."
        ) from exc

    reencrypted_records: list[tuple[bytes, bytes]] = []
    credentials_list = bundle.get("credentials")
    if not isinstance(credentials_list, list):
        raise CloudBackupError("Backup credentials list is invalid.")

    for item in credentials_list:
        if not isinstance(item, dict) or "encrypted_record" not in item or "nonce" not in item:
            raise CloudBackupError("Backup credential entry is malformed.")
        try:
            enc_rec = base64.b64decode(item["encrypted_record"], validate=True)
            nonce = base64.b64decode(item["nonce"], validate=True)
            plaintext_record = decrypt_record(enc_rec, nonce, backup_vault_key)
        except (InvalidTag, binascii.Error, TypeError, ValueError, KeyError) as exc:
            raise CloudBackupError("Backup credential decryption failed (tampered data).") from exc

        new_enc, new_nonce = encrypt_record(plaintext_record, current_vault_key)
        reencrypted_records.append((new_enc, new_nonce))

    return reencrypted_records
