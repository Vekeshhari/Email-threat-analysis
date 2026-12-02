from datetime import datetime
from email.message import EmailMessage
from io import BytesIO

import pytest
from werkzeug.datastructures import FileStorage

from app.services.eml_parser import parse_eml, read_eml_upload
from app.services.mailhog_service import extract_message
from app.utils.validators import ValidationError


def _eml(sender="Billing <billing@vendor.com>", html=False):
    msg = EmailMessage()
    msg["From"] = sender
    msg["Subject"] = "Invoice overdue"
    msg["Date"] = "Mon, 01 Jun 2026 10:30:00 +0000"
    if html:
        msg.set_content("plain fallback")
        msg.add_alternative("<p>Pay <a href='https://x.example'>now</a></p>", subtype="html")
    else:
        msg.set_content("Please pay the invoice.")
    return msg.as_bytes()


def test_parse_eml_extracts_sender_subject_body_and_date():
    parsed = parse_eml(_eml())
    assert parsed.sender == "billing@vendor.com"
    assert parsed.subject == "Invoice overdue"
    assert "Please pay the invoice" in parsed.body
    assert parsed.received_at.year == 2026


def test_multipart_prefers_html_part_and_keeps_hrefs_for_link_analysis():
    body = parse_eml(_eml(html=True)).body
    assert "https://x.example" in body  # raw HTML kept so href destinations can be checked
    assert "plain fallback" not in body


def test_eml_without_from_is_rejected():
    with pytest.raises(ValidationError):
        parse_eml(b"Subject: hi\n\nbody")


def test_empty_upload_is_rejected():
    with pytest.raises(ValidationError):
        parse_eml(b"   ")


def test_upload_extension_is_enforced():
    storage = FileStorage(stream=BytesIO(b"x"), filename="malware.exe")
    with pytest.raises(ValidationError, match="Only .eml"):
        read_eml_upload(storage, {"eml"}, 1024)


def test_upload_size_limit_is_enforced():
    storage = FileStorage(stream=BytesIO(b"a" * 2048), filename="big.eml")
    with pytest.raises(ValidationError, match="limit"):
        read_eml_upload(storage, {"eml"}, 1024)


def test_mailhog_item_is_normalised():
    item = {
        "ID": "abc-123",
        "Created": "2026-06-01T10:30:00.123456789Z",
        "Content": {"Headers": {"From": ["Fake CEO <ceo@company.com>"], "Subject": ["Payment"]},
                    "Body": "please pay"},
    }
    message = extract_message(item)
    assert message["message_id"] == "abc-123"
    assert message["sender"] == "ceo@company.com"
    assert message["received_at"] == datetime(2026, 6, 1, 10, 30, 0)


def test_mailhog_multipart_uses_html_part_body():
    item = {
        "ID": "m1",
        "Content": {
            "Headers": {"From": ["x@y.com"], "Subject": ["s"]},
            "Body": "raw mime blob",
            "MIME": {"Parts": [
                {"Headers": {"Content-Type": ["text/plain"]}, "Body": "plain text"},
                {"Headers": {"Content-Type": ["text/html"]}, "Body": "<p>html</p>"},
            ]},
        },
    }
    assert extract_message(item)["body"] == "<p>html</p>"


def test_mailhog_message_without_from_is_reported():
    with pytest.raises(ValueError):
        extract_message({"ID": "z", "Content": {"Headers": {}, "Body": ""}})
