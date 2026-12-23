from __future__ import annotations

import hashlib
import hmac

from flask import Blueprint, current_app, g, jsonify, request, session

from app import unlocked_required
from app.models.backup import (
    enqueue_backup_job,
    get_backup_for_user,
    list_backups_for_user,
)
from app.models.credential import replace_all_credentials_in_tx
from app.models.user import get_vault_key_row
from app.routes.common import error_response, wants_json
from app.services.cloud_service import CloudBackupError, parse_and_decrypt_bundle
from app.services.encryption_service import get_key
from app.services.automatic_backup_service import schedule_backup
from app.services.tigris_service import TigrisError, download_backup
from database.db import transaction

backup_bp = Blueprint("backup", __name__)


@backup_bp.get("/api/backups")
@unlocked_required
def list_backups():
    rows = list_backups_for_user(g.current_user["user_id"])
    return jsonify(
        {
            "ok": True,
            "backups": [
                {
                    "backup_id": row["backup_id"],
                    "file_name": row["file_name"],
                    "size_bytes": row["size_bytes"],
                    "created_at": row["created_at"].isoformat(),
                }
                for row in rows
            ],
        }
    )


@backup_bp.post("/backups/<int:backup_id>/restore")
@unlocked_required
def restore_backup(backup_id: int):
    user_id = g.current_user["user_id"]
    data = request.get_json(silent=True) if request.is_json else request.form
    data = data or {}
    master_password = data.get("backup_master_password") or ""
    if not isinstance(master_password, str) or not master_password:
        return error_response("Master password for the backup is required.", 400)

    backup_row = get_backup_for_user(backup_id, user_id)
    if backup_row is None:
        return error_response("Backup not found.", 404)

    prefix = backup_row["folder_path"]
    object_path = backup_row["remote_path"]
    if (
        not prefix.startswith(f"users/{user_id}/")
        or not object_path.startswith(prefix)
    ):
        current_app.logger.warning("Rejected a backup path outside user_id=%s scope.", user_id)
        return error_response("Backup not found.", 404)

    try:
        bundle = download_backup(object_path)
        actual_checksum = hashlib.sha256(bundle).hexdigest()
        if not hmac.compare_digest(actual_checksum, backup_row["checksum_sha256"]):
            raise CloudBackupError("Backup integrity check failed (checksum mismatch).")
        current_vault_key = get_key(session.get("sid"))
        key_row = get_vault_key_row(user_id)
        if current_vault_key is None or key_row is None:
            return error_response("Unlock your vault before restoring a backup.", 423)
        restored_records = parse_and_decrypt_bundle(
            bundle_bytes=bundle,
            backup_master_password=master_password,
            current_vault_key=current_vault_key,
        )
    except (CloudBackupError, TigrisError) as exc:
        return error_response(str(exc), 400)

    with transaction() as db:
        replace_all_credentials_in_tx(
            conn=db,
            user_id=user_id,
            key_id=int(key_row["key_id"]),
            records=restored_records,
        )
        generation = enqueue_backup_job(user_id, db=db)

    schedule_backup(
        current_app._get_current_object(),
        user_id,
        generation,
        current_vault_key,
        session.get("sid"),
    )
    payload = {"ok": True, "message": "Vault restored successfully.", "next_url": "/vault.html"}
    if wants_json():
        return jsonify(payload)
    return jsonify(payload)
