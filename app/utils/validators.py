"""Server-side input validation. Client-side checks are convenience only."""
import re
from email.utils import parseaddr


class ValidationError(ValueError):
    """Raised when user-supplied input is rejected."""


USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,50}$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$")
MAX_EMAIL_LENGTH = 255


def normalize_email(raw) -> str:
    """Extract the address from 'Name <addr>' forms and lowercase it."""
    _, address = parseaddr(raw or "")
    return (address or raw or "").strip().lower()


def validate_email_address(address) -> bool:
    return bool(address) and len(address) <= MAX_EMAIL_LENGTH and EMAIL_RE.match(address) is not None


def validate_registration(username, email, password, confirm) -> list[str]:
    errors = []
    if not USERNAME_RE.match(username or ""):
        errors.append("Username must be 3–50 characters: letters, numbers or underscore.")
    if not validate_email_address(email):
        errors.append("Enter a valid email address.")
    if len(password or "") < 10 or len(password or "") > 128:
        errors.append("Password must be 10–128 characters.")
    elif not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        errors.append("Password must contain at least one letter and one number.")
    if password != confirm:
        errors.append("Passwords do not match.")
    return errors
