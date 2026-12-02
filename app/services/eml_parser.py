"""Parses .eml uploads as inert data. Attachments are hashed, never executed or rendered."""
import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime

from app.services.email_analyzer import AttachmentInfo
from app.utils.validators import ValidationError

MAX_BODY_CHARS = 200_000
MAX_ATTACHMENTS = 50


@dataclass
class ParsedEmail:
    sender: str
    subject: str
    body: str
    received_at: datetime
    display_name: str = ""
    auth_header: str | None = None
    attachments: list = field(default_factory=list)
    reply_to: str | None = None
    return_path: str | None = None


def read_eml_upload(file_storage, allowed_extensions, max_bytes) -> bytes:
    filename = file_storage.filename or ""
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if extension not in allowed_extensions:
        raise ValidationError("Only .eml files can be uploaded.")
    raw = file_storage.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValidationError(f"File exceeds the {max_bytes // (1024 * 1024)} MB limit.")
    return raw


def parse_eml(raw: bytes) -> ParsedEmail:
    if not raw or not raw.strip():
        raise ValidationError("The uploaded .eml file is empty.")
    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except Exception as exc:
        raise ValidationError("The file could not be parsed as an email message.") from exc

    display_name, sender = parseaddr(str(message.get("From", "")))
    if not sender:
        raise ValidationError("No valid From address was found in the .eml file.")
    auth_header = message.get("Authentication-Results")
    return ParsedEmail(
        sender=sender.lower(),
        subject=str(message.get("Subject", "")).strip(),
        body=_extract_body(message)[:MAX_BODY_CHARS],
        received_at=_parse_date(message.get("Date")),
        display_name=display_name,
        auth_header=str(auth_header) if auth_header else None,
        attachments=_extract_attachments(message),
        reply_to=str(message.get("Reply-To")) if message.get("Reply-To") else None,
        return_path=str(message.get("Return-Path")) if message.get("Return-Path") else None,
    )


def _extract_body(message) -> str:
    part = message.get_body(preferencelist=("html", "plain"))
    if part is None:
        return ""
    try:
        return part.get_content() or ""
    except (KeyError, LookupError, ValueError):
        return ""


def _extract_attachments(message) -> list[AttachmentInfo]:
    found = []
    for part in message.iter_attachments():
        if len(found) >= MAX_ATTACHMENTS:
            break
        payload = part.get_payload(decode=True) or b""
        found.append(AttachmentInfo(
            filename=part.get_filename() or "unnamed",
            content_type=part.get_content_type(),
            size_bytes=len(payload),
            sha256=hashlib.sha256(payload).hexdigest(),
        ))
    return found


def _parse_date(value) -> datetime:
    if value:
        try:
            parsed = parsedate_to_datetime(str(value))
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone().replace(tzinfo=None)
            return parsed
        except (TypeError, ValueError):
            pass
    return datetime.now()
