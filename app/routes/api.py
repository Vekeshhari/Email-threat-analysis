"""JSON REST API consumed by the dashboard's JavaScript. Every endpoint requires
an authenticated session; mutating requests must carry the CSRF token header."""
from datetime import datetime
from math import ceil

from flask import Blueprint, current_app, g, jsonify, request

from app.database import repositories as repo
from app.services import scan_service
from app.services.eml_parser import parse_eml, read_eml_upload
from app.services.mailhog_service import MailHogError, sync_new_messages
from app.utils.auth import login_required
from app.utils.serialization import jsonable
from app.utils.validators import ValidationError

bp = Blueprint("api", __name__, url_prefix="/api")
MAX_PER_PAGE = 50


def _error(message, status):
    return jsonify(error=message), status


def _json_body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


@bp.errorhandler(ValidationError)
def _handle_validation(exc):
    return _error(str(exc), 400)


@bp.errorhandler(MailHogError)
def _handle_mailhog(exc):
    return _error(str(exc), 502)


@bp.post("/email/analyze")
@login_required
def analyze_email():
    uid = g.user["id"]
    if "eml_file" in request.files:
        raw = read_eml_upload(request.files["eml_file"],
                              current_app.config["ALLOWED_UPLOAD_EXTENSIONS"],
                              current_app.config["MAX_CONTENT_LENGTH"])
        parsed = parse_eml(raw)
        result = scan_service.analyze_and_store(
            uid, sender=parsed.sender, subject=parsed.subject, body=parsed.body,
            received_at=parsed.received_at, source="upload", display_name=parsed.display_name,
            auth_header=parsed.auth_header, attachments=parsed.attachments,
            reply_to=parsed.reply_to, return_path=parsed.return_path)
    else:
        data = _json_body() or request.form
        result = scan_service.analyze_and_store(
            uid, sender=str(data.get("sender", "")), subject=str(data.get("subject", "")),
            body=str(data.get("body", "")), received_at=datetime.now(), source="manual")
    return jsonify(result), 201


@bp.get("/scans")
@login_required
def list_scans():
    args = request.args
    try:
        page = max(1, int(args.get("page", 1)))
        per_page = min(MAX_PER_PAGE, max(1, int(args.get("per_page", 10))))
    except ValueError as exc:
        raise ValidationError("page and per_page must be whole numbers.") from exc

    classification = args.get("classification") or None
    if classification and classification not in repo.CLASSIFICATIONS:
        raise ValidationError("Unknown classification filter.")
    sort = args.get("sort", "created_at")
    if sort not in repo.SORTABLE:
        raise ValidationError("Unsupported sort field.")
    order = "asc" if args.get("order") == "asc" else "desc"
    search = (args.get("q") or "").strip()[:200]

    rows, total = repo.list_scans(g.user["id"], search=search, classification=classification,
                                  sort=sort, order=order, page=page, per_page=per_page)
    return jsonify(items=jsonable(rows), page=page, per_page=per_page,
                   total=total, pages=max(1, ceil(total / per_page)))


@bp.get("/scans/<int:scan_id>")
@login_required
def get_scan(scan_id):
    detail = scan_service.get_scan_detail(g.user["id"], scan_id)
    if detail is None:
        return _error("Scan not found.", 404)
    return jsonify(jsonable(detail))


@bp.delete("/scans/<int:scan_id>")
@login_required
def delete_scan(scan_id):
    if repo.delete_scan(g.user["id"], scan_id) == 0:
        return _error("Scan not found.", 404)
    return jsonify(deleted=scan_id)


@bp.post("/url/analyze")
@login_required
def analyze_url():
    row = scan_service.check_url(g.user["id"], str(_json_body().get("url", "")))
    return jsonify(jsonable(row)), 201


@bp.post("/url/<int:row_id>/refresh")
@login_required
def refresh_url(row_id):
    row = scan_service.refresh_url(g.user["id"], row_id)
    if row is None:
        return _error("URL check not found.", 404)
    return jsonify(jsonable(row))


@bp.get("/urls")
@login_required
def recent_urls():
    return jsonify(items=jsonable(repo.list_recent_url_analysis(g.user["id"])))


@bp.get("/dashboard/stats")
@login_required
def dashboard_stats():
    return jsonify(jsonable(scan_service.dashboard_stats(g.user["id"])))


@bp.post("/mailhog/sync")
@login_required
def mailhog_sync():
    summary = sync_new_messages(g.user["id"], current_app.config["MAILHOG_API_URL"])
    return jsonify(jsonable(summary))


@bp.post("/scans/<int:scan_id>/feedback")
@login_required
def submit_feedback(scan_id):
    data = _json_body()
    agrees = data.get("agrees")
    if not isinstance(agrees, bool):
        raise ValidationError("'agrees' must be true or false.")
    expected = data.get("expected_classification") or None
    if expected is not None and expected not in repo.CLASSIFICATIONS:
        raise ValidationError("Unknown expected classification.")
    note = str(data.get("note") or "").strip()[:500] or None
    feedback = scan_service.record_feedback(g.user["id"], scan_id, agrees, expected, note)
    if feedback is None:
        return _error("Scan not found.", 404)
    return jsonify(jsonable(feedback))
