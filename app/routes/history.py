"""Scan history pages, investigation reports and PDF export."""
from io import BytesIO

from flask import Blueprint, abort, flash, g, redirect, render_template, send_file, url_for

from app.database import repositories as repo
from app.services import scan_service
from app.services.report_pdf import build_scan_report_pdf
from app.utils.auth import login_required

bp = Blueprint("history", __name__, url_prefix="/history")


@bp.get("/")
@login_required
def index():
    return render_template("history/list.html")


@bp.get("/<int:scan_id>")
@login_required
def report(scan_id):
    detail = scan_service.get_scan_detail(g.user["id"], scan_id)
    if detail is None:
        abort(404)
    return render_template("history/report.html", d=detail)


@bp.get("/<int:scan_id>/pdf")
@login_required
def report_pdf(scan_id):
    detail = scan_service.get_scan_detail(g.user["id"], scan_id)
    if detail is None:
        abort(404)
    return send_file(BytesIO(build_scan_report_pdf(detail)), mimetype="application/pdf",
                     as_attachment=True, download_name=f"scan-{scan_id}-report.pdf")


@bp.post("/<int:scan_id>/trust")
@login_required
def trust_sender(scan_id):
    detail = scan_service.get_scan_detail(g.user["id"], scan_id)
    if detail is None:
        abort(404)
    repo.add_known_sender(g.user["id"], detail["scan"]["sender"])
    flash("Sender added to your trusted list. Future lookalikes will be compared against it.", "success")
    return redirect(url_for("history.report", scan_id=scan_id))
