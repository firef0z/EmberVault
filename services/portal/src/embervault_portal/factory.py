"""Application factory for EmberVault Portal."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from flask import Flask

from embervault_portal.blueprints.portal import portal_bp
from embervault_portal.orchestrator_client import OrchestratorPortalClient


def _read_env_or_file(env_var: str, file_env_var: str | None = None) -> str:
    """Resolve configuration value from *_FILE path or environment variable."""
    if file_env_var:
        file_path_str = os.environ.get(file_env_var, "").strip()
        if file_path_str:
            file_path = Path(file_path_str)
            if not file_path.is_file():
                raise RuntimeError(
                    f"Configuration error: file specified in {file_env_var}='{file_path_str}' does not exist."
                )
            return file_path.read_text(encoding="utf-8").strip()
    return os.environ.get(env_var, "").strip()


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure EmberVault Portal Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )

    if test_config:
        app.config.update(test_config)

    raw_secret = str(
        (test_config or {}).get("SECRET_KEY")
        or _read_env_or_file("PORTAL_SECRET_KEY", "PORTAL_SECRET_KEY_FILE")
    ).strip()
    env = os.environ.get("EMBERVAULT_ENV", "dev").strip().lower()
    insecure_defaults = {
        "embervault-portal-secret-key-change-in-prod",
        "portal_secret_key_change_in_production",
    }
    if env in ("prod", "production") and not app.config.get("TESTING"):
        if not raw_secret or raw_secret in insecure_defaults or len(raw_secret) < 32:
            raise RuntimeError(
                "PORTAL_SECRET_KEY (or PORTAL_SECRET_KEY_FILE) must be set to a random "
                "value of at least 32 characters in production."
            )

    app.config["SECRET_KEY"] = raw_secret or "embervault-portal-secret-key-change-in-prod"
    app.config["SESSION_COOKIE_NAME"] = "embervault_portal_session"
    app.config["SESSION_COOKIE_PATH"] = "/"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    from datetime import timedelta

    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=72)

    orch_url = os.environ.get("EMBERVAULT_ORCHESTRATOR_URL", "http://orchestrator:8081")
    timeout_s = int(os.environ.get("PORTAL_ORCHESTRATOR_TIMEOUT", "15"))
    connect_timeout_s = float(os.environ.get("PORTAL_ORCHESTRATOR_CONNECT_TIMEOUT", "4.0"))
    internal_api_token = _read_env_or_file(
        "EMBERVAULT_INTERNAL_API_TOKEN", "EMBERVAULT_INTERNAL_API_TOKEN_FILE"
    )

    if test_config:
        if "EMBERVAULT_ORCHESTRATOR_URL" in test_config:
            orch_url = test_config["EMBERVAULT_ORCHESTRATOR_URL"]
        if "PORTAL_ORCHESTRATOR_TIMEOUT" in test_config:
            timeout_s = int(test_config["PORTAL_ORCHESTRATOR_TIMEOUT"])
        if "PORTAL_ORCHESTRATOR_CONNECT_TIMEOUT" in test_config:
            connect_timeout_s = float(test_config["PORTAL_ORCHESTRATOR_CONNECT_TIMEOUT"])
        if "EMBERVAULT_INTERNAL_API_TOKEN" in test_config:
            internal_api_token = str(test_config["EMBERVAULT_INTERNAL_API_TOKEN"] or "").strip()

    app.extensions["orchestrator_client"] = OrchestratorPortalClient(
        base_url=orch_url,
        timeout_seconds=timeout_s,
        connect_timeout=connect_timeout_s,
        internal_api_token=internal_api_token,
    )

    _branding_cache: dict[str, Any] = {"data": None, "ts": 0.0}

    @app.context_processor
    def inject_portal_branding() -> dict[str, Any]:
        import time

        now = time.time()
        client = app.extensions.get("orchestrator_client")
        branding = None
        if _branding_cache["data"] and (now - _branding_cache["ts"] < 30.0):
            branding = _branding_cache["data"]
        elif client:
            try:
                branding = client.get_portal_branding()
                _branding_cache["data"] = branding
                _branding_cache["ts"] = now
            except Exception:
                _branding_cache["ts"] = now
                _branding_cache["data"] = {
                    "status": "ok",
                    "app_name": "EmberVault public portal",
                    "custom_app_name": "",
                    "has_custom_logo": False,
                    "logo_data": None,
                }

        branding = branding or {}
        app_name = branding.get("app_name") or "EmberVault public portal"
        language = str(branding.get("language") or "en").strip().lower()
        from embervault_portal.i18n import get_portal_translator, get_portal_i18n_dict
        import base64
        import hashlib
        import json
        import os

        logo_data = str(branding.get("logo_data") or "").strip()
        if logo_data.startswith("data:"):
            portal_logo_url = logo_data
        elif logo_data:
            v = hashlib.sha256(logo_data.encode("utf-8")).hexdigest()[:10]
            portal_logo_url = f"/share-logo?v={v}"
        else:
            try:
                img_path = os.path.join(app.root_path, "static", "img", "logo.svg")
                with open(img_path, "rb") as f:
                    portal_logo_url = (
                        f"data:image/svg+xml;base64,{base64.b64encode(f.read()).decode('ascii')}"
                    )
            except Exception:
                portal_logo_url = "/share-logo"

        return {
            "portal_app_name": app_name,
            "portal_logo_url": portal_logo_url,
            "has_portal_custom_logo": bool(branding.get("has_custom_logo")),
            "portal_language": language,
            "_": get_portal_translator(language),
            "I18N_JSON": json.dumps(get_portal_i18n_dict(language)),
        }

    app.register_blueprint(portal_bp)

    return app
