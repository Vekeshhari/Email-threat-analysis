"""Session-based authentication helpers."""
from functools import wraps
from urllib.parse import urlparse

from flask import g, jsonify, redirect, request, session, url_for

from app.database import repositories as repo


def load_logged_in_user():
    if request.endpoint == "static":
        g.user = None
        return
    user_id = session.get("user_id")
    g.user = repo.get_user_by_id(user_id) if user_id else None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            if request.path.startswith("/api/"):
                return jsonify(error="Authentication required."), 401
            return redirect(url_for("auth.login", next=request.full_path))
        return view(*args, **kwargs)
    return wrapped


def is_safe_next(target) -> bool:
    """Only allow relative, same-site redirects after login (prevents open redirects)."""
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")
