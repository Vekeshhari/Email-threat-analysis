"""Blueprint registration."""
from app.routes import api, auth, dashboard, email, history, mailhog, url


def register_blueprints(app):
    for module in (auth, dashboard, email, url, history, mailhog, api):
        app.register_blueprint(module.bp)
