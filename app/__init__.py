"""Application factory."""
import logging
import os
import secrets

from flask import Flask, g, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from app.database import db
from app.extensions import csrf
from config import config_by_name

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self' https://cdn.jsdelivr.net; connect-src 'self'; "
    "frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
)


def create_app(config_name: str | None = None) -> Flask:
    config_name = config_name or os.getenv("FLASK_CONFIG", "development")
    app = Flask(__name__)
    app.config.from_object(config_by_name[config_name])

    if not app.config.get("SECRET_KEY"):
        app.config["SECRET_KEY"] = secrets.token_hex(32)
        logging.getLogger(__name__).warning(
            "SECRET_KEY is not set; using a random key. Sessions will reset on restart."
        )

    logging.basicConfig(
        level=app.config["LOG_LEVEL"],
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    csrf.init_app(app)
    db.init_app(app)

    from app.utils.auth import load_logged_in_user
    app.before_request(load_logged_in_user)

    from app.routes import register_blueprints
    register_blueprints(app)

    _register_error_handlers(app)
    _register_security_headers(app)

    @app.context_processor
    def inject_globals():
        return {"current_user": g.get("user")}

    return app


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def handle_http_error(err):
        message = err.description
        if err.code == 413:
            message = "The uploaded file is too large."
        if request.path.startswith("/api/"):
            return jsonify(error=message), err.code
        return render_template("error.html", code=err.code, title=err.name, message=message), err.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(exc):
        app.logger.exception("Unhandled error: %s", exc)
        if request.path.startswith("/api/"):
            return jsonify(error="An unexpected server error occurred."), 500
        return render_template(
            "error.html", code=500, title="Server error",
            message="Something went wrong. Please try again.",
        ), 500


def _register_security_headers(app: Flask) -> None:
    @app.after_request
    def add_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response
