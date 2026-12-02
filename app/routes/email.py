"""Email analysis page and trusted-sender (spoof baseline) management."""
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.database import repositories as repo
from app.utils.auth import login_required
from app.utils.validators import normalize_email, validate_email_address

bp = Blueprint("email", __name__, url_prefix="/email")


@bp.get("/analyze")
@login_required
def analyze():
    return render_template("email/analyze.html")


@bp.get("/senders")
@login_required
def senders():
    return render_template("email/senders.html", senders=repo.list_known_senders(g.user["id"]))


@bp.post("/senders/add")
@login_required
def add_sender():
    address = normalize_email(request.form.get("email", ""))
    if not validate_email_address(address):
        flash("Enter a valid sender email address.", "danger")
    else:
        repo.add_known_sender(g.user["id"], address)
        flash(f"{address} is now a trusted sender.", "success")
    return redirect(url_for("email.senders"))


@bp.post("/senders/remove")
@login_required
def remove_sender():
    address = normalize_email(request.form.get("email", ""))
    repo.remove_known_sender(g.user["id"], address)
    flash(f"{address} was removed from trusted senders.", "info")
    return redirect(url_for("email.senders"))
