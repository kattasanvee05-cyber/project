from __future__ import annotations

import os

from flask import Flask, abort, jsonify, redirect, render_template, request, session
from flask_wtf.csrf import CSRFError, CSRFProtect

from config import CONFIG_BY_NAME, ProductionConfig
from database.db import close_db, init_db


PAGE_TEMPLATES = {
    "dashboard",
    "login",
    "password_generator",
    "register",
    "security",
    "settings",
    "vault",
    "verify_2fa",
}
_PUBLIC_PAGES = {"login", "register"}
_csrf = CSRFProtect()


def unlocked_required(view):
    from app.security import login_required

    return login_required(vault_unlocked=True)(view)


def create_app(config_name: str | type | None = None, *, init_database: bool = True) -> Flask:
    config_name = config_name or os.getenv("FLASK_CONFIG", "development")
    if isinstance(config_name, str):
        try:
            config_class = CONFIG_BY_NAME[config_name.lower()]
        except KeyError as exc:
            raise ValueError(f"Unknown Flask configuration: {config_name}") from exc
    elif isinstance(config_name, type):
        config_class = config_name
    else:
        raise TypeError("config_name must be a configuration name or class.")

    app = Flask(__name__)
    app.config.from_object(config_class)
    secret_key_length = len(str(app.config["SECRET_KEY"]).encode("utf-8"))
    if issubclass(config_class, ProductionConfig):
        if secret_key_length < 32:
            raise RuntimeError("Production SECRET_KEY must contain at least 32 bytes.")
    elif secret_key_length < 32:
        app.logger.warning("SECRET_KEY should contain at least 32 bytes.")
    app.teardown_appcontext(close_db)
    _csrf.init_app(app)

    from app.routes.auth import auth_bp
    from app.routes.backup import backup_bp
    from app.routes.recovery import recovery_bp
    from app.routes.settings import settings_bp
    from app.routes.totp import totp_bp
    from app.routes.vault import vault_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(backup_bp)
    app.register_blueprint(recovery_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(totp_bp)
    app.register_blueprint(vault_bp)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/<page>.html")
    def render_page(page: str):
        if page not in PAGE_TEMPLATES:
            abort(404)
        if page in _PUBLIC_PAGES:
            return render_template(f"{page}.html")

        if page == "verify_2fa":
            if not session.get("sid"):
                return redirect("/login.html")
            target = "/totp/setup" if session.get("auth_stage") == "setup" else "/totp/verify"
            return redirect(target)

        from app.security import current_user

        user = current_user(require_unlocked=True)
        if user is None:
            if session.get("pending_2fa"):
                return redirect("/totp/setup" if session.get("auth_stage") == "setup" else "/totp/verify")
            return redirect("/login.html")
        return render_template(f"{page}.html", username=user["username"])

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error: CSRFError):
        if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({"ok": False, "error": "Your form security token expired. Refresh and try again."}), 400
        return render_template("login.html"), 400

    if init_database:
        with app.app_context():
            init_db()

    return app
