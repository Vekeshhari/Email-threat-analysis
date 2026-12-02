"""Shared Flask extensions, initialised in the application factory."""
from flask_wtf.csrf import CSRFProtect

csrf = CSRFProtect()
