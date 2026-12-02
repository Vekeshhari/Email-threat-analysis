"""MailHog integration for the local test environment only.

Reads messages from the configured MailHog API, skips any message ID already
stored for the user, and analyses the rest. No external mailbox is accessed."""
import logging
from datetime import datetime
from email.utils import parseaddr

import requests

from app.database import repositories as repo
from app.services import scan_service
from app.utils.validators import ValidationError

logger = logging.getLogger(__name__)


class MailHogError(Exception):
    pass


def fetch_messages(api_url: str, timeout: float = 5.0) -> list:
    try:
        response = requests.get(api_url, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:
        raise MailHogError(f"MailHog is unreachable at {api_url}.") from exc
    except ValueError as exc:
        raise MailHogError("MailHog returned an invalid response.") from exc
    return payload.get("items", [])


def _first(value) -> str:
    if isinstance(value, list):
        return value[0] if value else ""
    return value or ""


def _parse_created(value) -> datetime:
    # MailHog timestamps carry nanoseconds that datetime cannot parse directly
    if value:
        try:
            return datetime.strptime(str(value)[:19], "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    return datetime.now()


def _pick_body(content: dict) -> str:
    parts = (content.get("MIME") or {}).get("Parts") or []

    def part_type(part):
        return _first((part.get("Headers") or {}).get("Content-Type")).lower()

    chosen = next((p for p in parts if part_type(p).startswith("text/html")), None) or \
        next((p for p in parts if part_type(p).startswith("text/plain")), None)
    return chosen.get("Body", "") if chosen else content.get("Body", "")


def extract_message(item: dict) -> dict:
    message_id = item.get("ID")
    if not message_id:
        raise ValueError("MailHog message has no ID.")
    content = item.get("Content") or {}
    headers = content.get("Headers") or {}
    _, sender = parseaddr(_first(headers.get("From")))
    if not sender:
        raise ValueError(f"Message {message_id} has no usable From header.")
    return {
        "message_id": message_id,
        "sender": sender.lower(),
        "subject": _first(headers.get("Subject")),
        "body": _pick_body(content),
        "received_at": _parse_created(item.get("Created")),
        "display_name": _first(headers.get("From")).split("<")[0].strip().strip('"'),
        "auth_header": _first(headers.get("Authentication-Results")) or None,
        "reply_to": _first(headers.get("Reply-To")) or None,
        "return_path": _first(headers.get("Return-Path")) or None,
    }


def sync_new_messages(user_id: int, api_url: str, max_items: int = 50) -> dict:
    items = fetch_messages(api_url)
    summary = {"fetched": len(items), "processed": [], "duplicates": 0, "errors": []}

    for item in items[:max_items]:
        try:
            message = extract_message(item)
        except ValueError as exc:
            summary["errors"].append(str(exc))
            continue

        if repo.message_exists(user_id, message["message_id"]):
            summary["duplicates"] += 1
            continue

        try:
            result = scan_service.analyze_and_store(
                user_id,
                sender=message["sender"],
                subject=message["subject"],
                body=message["body"],
                received_at=message["received_at"],
                source="mailhog",
                message_id=message["message_id"],
                display_name=message["display_name"],
                auth_header=message["auth_header"],
                reply_to=message["reply_to"],
                return_path=message["return_path"],
            )
        except ValidationError as exc:
            summary["errors"].append(f"{message['message_id']}: {exc}")
            continue

        summary["processed"].append({
            "message_id": message["message_id"],
            "sender": message["sender"],
            "subject": message["subject"],
            **result,
        })
    return summary
