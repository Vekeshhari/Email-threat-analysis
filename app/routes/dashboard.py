from flask import Blueprint, g, redirect, render_template, url_for

from app.utils.auth import login_required

bp = Blueprint("dashboard", __name__)


@bp.get("/")
def root():
    return redirect(url_for("dashboard.index") if g.user else url_for("auth.login"))


@bp.get("/dashboard")
@login_required
def index():
    return render_template("dashboard.html")
