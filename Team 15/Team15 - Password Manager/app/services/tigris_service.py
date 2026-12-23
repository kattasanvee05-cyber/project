from __future__ import annotations

import hashlib
import os
from urllib.parse import urlparse

import boto3
from botocore.client import Config
from botocore.exceptions import BotoCoreError, ClientError

MAX_BACKUP_SIZE = 25 * 1024 * 1024


class TigrisError(Exception):
    """Safe error raised for Tigris storage operations."""


def is_tigris_configured() -> bool:
    endpoint = os.getenv("AWS_ENDPOINT_URL", "").strip()
    parsed_endpoint = urlparse(endpoint)
    return bool(
        os.getenv("AWS_ACCESS_KEY_ID", "").strip()
        and os.getenv("AWS_SECRET_ACCESS_KEY", "").strip()
        and os.getenv("TIGRIS_BUCKET_NAME", "").strip()
        and parsed_endpoint.scheme == "https"
        and parsed_endpoint.netloc
    )


def _bucket_name() -> str:
    bucket = os.getenv("TIGRIS_BUCKET_NAME", "").strip()
    if not bucket:
        raise TigrisError("Tigris bucket is not configured.")
    return bucket


def _validate_object_path(object_path: str) -> str:
    if (
        not isinstance(object_path, str)
        or not object_path
        or object_path.startswith("/")
        or "\\" in object_path
        or any(part in {"", ".", ".."} for part in object_path.split("/"))
    ):
        raise TigrisError("Invalid backup object path.")
    return object_path


def get_tigris_client():
    endpoint = os.getenv("AWS_ENDPOINT_URL", "").strip()
    access_key = os.getenv("AWS_ACCESS_KEY_ID", "").strip()
    secret_key = os.getenv("AWS_SECRET_ACCESS_KEY", "").strip()
    if not endpoint or not access_key or not secret_key:
        raise TigrisError("Tigris storage is not configured.")
    parsed_endpoint = urlparse(endpoint)
    if parsed_endpoint.scheme != "https" or not parsed_endpoint.netloc:
        raise TigrisError("Tigris endpoint must use HTTPS.")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="auto",
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "virtual"},
            retries={"mode": "standard", "max_attempts": 3},
        ),
    )


def check_tigris_bucket() -> None:
    try:
        get_tigris_client().head_bucket(Bucket=_bucket_name())
    except TigrisError:
        raise
    except (BotoCoreError, ClientError) as exc:
        raise TigrisError("Unable to connect to the configured Tigris bucket.") from exc


def upload_backup(object_path: str, encrypted_backup: bytes) -> None:
    object_path = _validate_object_path(object_path)
    if not isinstance(encrypted_backup, bytes) or not encrypted_backup:
        raise TigrisError("Encrypted backup is empty or invalid.")
    if len(encrypted_backup) > MAX_BACKUP_SIZE:
        raise TigrisError("Backup file exceeds the 25 MB size limit.")

    checksum = hashlib.sha256(encrypted_backup).hexdigest()
    try:
        client = get_tigris_client()
        bucket = _bucket_name()
        client.put_object(
            Bucket=bucket,
            Key=object_path,
            Body=encrypted_backup,
            ContentType="application/octet-stream",
            Metadata={"sha256": checksum},
        )
        result = client.head_object(Bucket=bucket, Key=object_path)
    except TigrisError:
        raise
    except (BotoCoreError, ClientError) as exc:
        raise TigrisError("Tigris could not confirm the encrypted backup upload.") from exc

    metadata = result.get("Metadata", {})
    if result.get("ContentLength") != len(encrypted_backup) or metadata.get("sha256") != checksum:
        raise TigrisError("Tigris did not confirm the complete encrypted backup upload.")


def download_backup(object_path: str) -> bytes:
    object_path = _validate_object_path(object_path)
    try:
        result = get_tigris_client().get_object(
            Bucket=_bucket_name(),
            Key=object_path,
        )
        body = result["Body"]
        try:
            chunks: list[bytes] = []
            size = 0
            while True:
                chunk = body.read(64 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_BACKUP_SIZE:
                    raise TigrisError("Backup file exceeds the 25 MB size limit.")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            body.close()
    except TigrisError:
        raise
    except (BotoCoreError, ClientError, KeyError) as exc:
        raise TigrisError("Tigris could not download this backup.") from exc
