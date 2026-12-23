from __future__ import annotations

import base64
import json
import os
import secrets

import pytest
from dotenv import load_dotenv

from app.services.encryption_service import encrypt_bytes
from app.services.tigris_service import (
    check_tigris_bucket,
    download_backup,
    get_tigris_client,
    upload_backup,
)

load_dotenv()


@pytest.mark.integration
@pytest.mark.skipif(
    os.getenv("RUN_TIGRIS_INTEGRATION") != "1",
    reason="Set RUN_TIGRIS_INTEGRATION=1 to use the configured private bucket.",
)
def test_real_tigris_encrypted_object_upload_download():
    check_tigris_bucket()
    bucket = os.environ["TIGRIS_BUCKET_NAME"]
    object_path = f"integration-tests/{secrets.token_hex(16)}.vault"
    ciphertext, nonce = encrypt_bytes(
        b"synthetic password vault backup integration-test data",
        secrets.token_bytes(32),
    )
    encrypted_payload = json.dumps(
        {
            "format_version": 2,
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        },
        sort_keys=True,
    ).encode("ascii")
    try:
        upload_backup(object_path, encrypted_payload)
        assert download_backup(object_path) == encrypted_payload
    finally:
        get_tigris_client().delete_object(Bucket=bucket, Key=object_path)
