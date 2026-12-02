"""VirusTotal client tests with a mocked HTTP session. No real API key or network is used."""
from unittest.mock import MagicMock

import pytest
import requests

from app.services.url_analyzer import VirusTotalClient, validate_url


def _response(status=200, payload=None):
    response = MagicMock()
    response.status_code = status
    response.json.return_value = payload or {}
    return response


def _client(session, **kwargs):
    return VirusTotalClient(api_key="test-key", session=session, sleep=lambda _s: None, **kwargs)


def test_unconfigured_client_never_touches_the_network():
    session = MagicMock()
    report = VirusTotalClient(api_key="", session=session).analyze_url("https://example.com")
    assert report.status == "unconfigured"
    session.post.assert_not_called()
    session.get.assert_not_called()


def test_completed_analysis_is_parsed_and_classified():
    session = MagicMock()
    session.post.return_value = _response(200, {"data": {"id": "abc123"}})
    session.get.return_value = _response(200, {"data": {"attributes": {
        "status": "completed",
        "stats": {"malicious": 4, "suspicious": 1, "harmless": 60, "undetected": 10},
    }}})
    report = _client(session).analyze_url("https://evil.example")
    assert report.status == "completed"
    assert report.malicious == 4 and report.harmless == 60
    assert report.reputation == "malicious"


def test_rate_limit_is_reported_not_raised():
    session = MagicMock()
    session.post.return_value = _response(429)
    report = _client(session).analyze_url("https://example.com")
    assert report.status == "rate_limited"


def test_invalid_api_key_is_reported_clearly():
    session = MagicMock()
    session.post.return_value = _response(401)
    report = _client(session).analyze_url("https://example.com")
    assert report.status == "error" and "rejected the API key" in report.message


def test_timeout_is_handled():
    session = MagicMock()
    session.post.side_effect = requests.Timeout()
    report = _client(session).analyze_url("https://example.com")
    assert report.status == "timeout"


def test_queued_analysis_returns_pending_with_analysis_id():
    session = MagicMock()
    session.post.return_value = _response(200, {"data": {"id": "queued-1"}})
    session.get.return_value = _response(200, {"data": {"attributes": {"status": "queued"}}})
    report = _client(session, poll_attempts=2).analyze_url("https://example.com")
    assert report.status == "pending"
    assert report.analysis_id == "queued-1"
    assert session.get.call_count == 2


def test_api_key_is_sent_in_header_only():
    session = MagicMock()
    session.post.return_value = _response(200, {"data": {"id": "x"}})
    session.get.return_value = _response(200, {"data": {"attributes": {"status": "completed", "stats": {}}}})
    _client(session).analyze_url("https://example.com")
    assert session.post.call_args.kwargs["headers"] == {"x-apikey": "test-key"}
    assert session.post.call_args.kwargs["data"] == {"url": "https://example.com"}
    assert session.post.call_args.kwargs["timeout"] == 10.0


@pytest.mark.parametrize("raw", ["", "ftp://files.example.com", "https://", "https://exa mple.com", "javascript:alert(1)"])
def test_validate_url_rejects_bad_input(raw):
    with pytest.raises(ValueError):
        validate_url(raw)


def test_validate_url_accepts_http_and_https():
    assert validate_url("  https://example.com/path?q=1 ") == "https://example.com/path?q=1"
    assert validate_url("http://example.com") == "http://example.com"
