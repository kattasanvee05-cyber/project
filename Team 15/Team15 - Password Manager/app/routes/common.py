from __future__ import annotations

from typing import Any

from flask import flash, jsonify, redirect, request


def request_data() -> dict[str, Any]:
    if request.is_json:
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else {}
    return request.form.to_dict()


def wants_json() -> bool:
    return (
        request.is_json
        or request.path.startswith("/api/")
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or "application/json" in request.headers.get("Accept", "")
    )


def success_response(
    payload: dict[str, Any],
    *,
    status: int = 200,
    location: str = "/dashboard.html",
):
    if wants_json():
        return jsonify({"ok": True, **payload}), status
    message = payload.get("message")
    if message:
        flash(str(message), "success")
    return redirect(location)


def error_response(message: str, status: int = 400, *, location: str | None = None):
    if wants_json():
        return jsonify({"ok": False, "error": message}), status
    flash(message, "error")
    return redirect(location or request.referrer or "/")
