from flask import Blueprint, current_app, render_template

from app.utils.auth import login_required

bp = Blueprint("mailhog", __name__, url_prefix="/mailhog")


@bp.get("/")
@login_required
def index():
    return render_template("mailhog/index.html", api_url=current_app.config["MAILHOG_API_URL"])
