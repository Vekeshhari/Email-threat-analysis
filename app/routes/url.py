from flask import Blueprint, render_template

from app.utils.auth import login_required

bp = Blueprint("url", __name__, url_prefix="/urls")


@bp.get("/")
@login_required
def index():
    return render_template("url/check.html")
