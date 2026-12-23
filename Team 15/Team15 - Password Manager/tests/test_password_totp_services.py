from __future__ import annotations

import pyotp

from app.services import password_service, totp_service


def test_password_generator_includes_selected_character_types():
    password = password_service.generate_password(
        length=12,
        use_upper=True,
        use_lower=False,
        use_digits=True,
        use_special=False,
    )

    assert len(password) == 12
    assert any(character in password_service.UPPERCASE_CHARS for character in password)
    assert any(character in password_service.DIGIT_CHARS for character in password)
    assert all(
        character in password_service.UPPERCASE_CHARS + password_service.DIGIT_CHARS
        for character in password
    )


def test_totp_encryption_verification_and_replay_protection(monkeypatch):
    secret = totp_service.generate_totp_secret()
    key = b"k" * 32
    encrypted, nonce = totp_service.encrypt_totp_secret(secret, key)
    assert totp_service.decrypt_totp_secret(encrypted, nonce, key) == secret

    current_step = 60_000
    monkeypatch.setattr(
        "app.services.totp_service.time.time",
        lambda: current_step * totp_service.TOTP_INTERVAL_SECONDS,
    )
    code = pyotp.TOTP(secret).at(current_step * totp_service.TOTP_INTERVAL_SECONDS)

    assert totp_service.verify_totp_code(secret, code) == (True, current_step)
    assert totp_service.verify_totp_code(secret, code, current_step) == (False, None)
    assert totp_service.verify_totp_code(secret, "not-a-code") == (False, None)


def test_recovery_codes_are_hashed_and_verifiable(monkeypatch):
    monkeypatch.setattr(totp_service, "hash_password", lambda code: f"hashed:{code}")
    monkeypatch.setattr(
        totp_service,
        "verify_password",
        lambda code, code_hash: code_hash == f"hashed:{code}",
    )

    plaintext_codes, hashed_codes = totp_service.generate_recovery_codes()

    assert len(plaintext_codes) == len(hashed_codes) == totp_service.RECOVERY_CODE_COUNT
    assert len(set(plaintext_codes)) == len(plaintext_codes)
    assert hashed_codes == [f"hashed:{code}" for code in plaintext_codes]
    assert totp_service.verify_recovery_code(plaintext_codes[0], hashed_codes[0])
    assert not totp_service.verify_recovery_code("wrong-code", hashed_codes[0])
