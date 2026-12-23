from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets

import pytest

from app.services import tigris_service
from app.services.encryption_service import encrypt_bytes


class FakeS3:
    def __init__(self):
        self.objects: dict[tuple[str, str], tuple[bytes, dict[str, str]]] = {}
        self.checked_buckets: list[str] = []

    def head_bucket(self, *, Bucket):
        self.checked_buckets.append(Bucket)
        return {}

    def put_object(self, *, Bucket, Key, Body, Metadata, ContentType):
        assert ContentType == "application/octet-stream"
        self.objects[(Bucket, Key)] = (Body, Metadata)
        return {"ETag": '"synthetic"'}

    def head_object(self, *, Bucket, Key):
        body, metadata = self.objects[(Bucket, Key)]
        return {"ContentLength": len(body), "Metadata": metadata}

    def get_object(self, *, Bucket, Key):
        body, _metadata = self.objects[(Bucket, Key)]
        return {"Body": io.BytesIO(body)}


def _configure_tigris(monkeypatch, fake_s3):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test-access-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://tigris.test")
    monkeypatch.setenv("TIGRIS_BUCKET_NAME", "private-test-bucket")
    monkeypatch.setattr(tigris_service.boto3, "client", lambda *args, **kwargs: fake_s3)


def test_tigris_client_uses_environment_and_auto_region(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-access")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-secret")
    monkeypatch.setenv("AWS_ENDPOINT_URL", "https://tigris.test")
    captured = {}

    def fake_client(service, **kwargs):
        captured.update(service=service, **kwargs)
        return object()

    monkeypatch.setattr(tigris_service.boto3, "client", fake_client)
    tigris_service.get_tigris_client()
    assert captured["service"] == "s3"
    assert captured["endpoint_url"] == "https://tigris.test"
    assert captured["aws_access_key_id"] == "synthetic-access"
    assert captured["aws_secret_access_key"] == "synthetic-secret"
    assert captured["region_name"] == "auto"
    assert captured["config"].signature_version == "s3v4"


def test_private_bucket_connect_upload_and_download_round_trip(monkeypatch):
    fake_s3 = FakeS3()
    _configure_tigris(monkeypatch, fake_s3)
    tigris_service.check_tigris_bucket()
    ciphertext_bytes, nonce = encrypt_bytes(
        b"synthetic credentials for a storage integration test",
        secrets.token_bytes(32),
    )
    ciphertext = json.dumps(
        {
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ciphertext_bytes).decode("ascii"),
        },
        sort_keys=True,
    ).encode("ascii")
    assert b"synthetic credentials" not in ciphertext
    tigris_service.upload_backup("users/17/random-prefix/vault-1.vault", ciphertext)
    downloaded = tigris_service.download_backup("users/17/random-prefix/vault-1.vault")

    assert fake_s3.checked_buckets == ["private-test-bucket"]
    assert downloaded == ciphertext
    saved, metadata = fake_s3.objects[
        ("private-test-bucket", "users/17/random-prefix/vault-1.vault")
    ]
    assert saved == ciphertext
    assert metadata["sha256"] == hashlib.sha256(ciphertext).hexdigest()


@pytest.mark.parametrize("path", ["../other-user/file", "/users/1/file", "users\\1\\file"])
def test_tigris_rejects_unsafe_object_paths(path):
    with pytest.raises(tigris_service.TigrisError):
        tigris_service.download_backup(path)
