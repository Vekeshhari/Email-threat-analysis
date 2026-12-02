"""Registration, login and logout."""
import logging

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from pymysql.err import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.database import repositories as repo
from app.utils.auth import is_safe_next
from app.utils.validators import normalize_email, validate_registration

bp = Blueprint("auth", __name__)
logger = logging.getLogger(__name__)

# Used to keep login timing constant when the email does not exist (prevents account enumeration)
_DUMMY_HASH = generate_password_hash("timing-equaliser-password-1")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        errors = validate_registration(username, email, password, confirm)
        if errors:
            for message in errors:
                flash(message, "danger")
        else:
            try:
                repo.create_user(username, email, generate_password_hash(password))
            except IntegrityError:
                flash("That username or email is already registered.", "danger")
            else:
                flash("Account created. Please sign in.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=request.form)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        email = normalize_email(request.form.get("email", ""))
        password = request.form.get("password", "")
        user = repo.get_user_by_email(email) if email else None
        valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
        if user and valid:
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            next_url = request.args.get("next")
            return redirect(next_url if is_safe_next(next_url) else url_for("dashboard.index"))
        logger.warning("Failed login attempt from %s", request.remote_addr)
        flash("Invalid email or password.", "danger")
    return render_template("auth/login.html", form=request.form)


@bp.post("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))
