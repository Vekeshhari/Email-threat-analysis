"""VirusTotal v3 client. The API key stays server-side and every call has a timeout.

Data sent to VirusTotal: the full URL string only (never the email body, sender
or recipient). Results are cached per scan in the url_analysis table."""
import logging
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

VT_API_BASE = "https://www.virustotal.com/api/v3"
MAX_URL_LENGTH = 2048


@dataclass
class FileReport:
    sha256: str
    status: str  # completed | not_found | unconfigured | rate_limited | error | timeout
    malicious: int = 0
    suspicious: int = 0
    message: str = ""


class VirusTotalError(Exception):
    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


def validate_url(raw) -> str:
    url = (raw or "").strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(f"Enter a URL of up to {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL must not contain spaces.")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a host.")
    return url


@dataclass
class UrlReport:
    url: str
    status: str  # completed | pending | error | rate_limited | timeout | unconfigured
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    analysis_id: str | None = None
    message: str = ""

    @property
    def reputation(self) -> str:
        if self.malicious > 0:
            return "malicious"
        if self.suspicious > 0:
            return "suspicious"
        if self.harmless > 0 and self.status == "completed":
            return "harmless"
        return "unknown"


class VirusTotalClient:
    def __init__(self, api_key, timeout=10.0, poll_attempts=2, poll_delay=1.5,
                 session=None, sleep=time.sleep):
        self.api_key = api_key or ""
        self.timeout = timeout
        self.poll_attempts = max(1, poll_attempts)
        self.poll_delay = poll_delay
        self.session = session or requests.Session()
        self.sleep = sleep

    def is_configured(self) -> bool:
        return bool(self.api_key)

    # -- low-level HTTP ------------------------------------------------------
    def _headers(self):
        return {"x-apikey": self.api_key}

    @staticmethod
    def _check_status(response):
        code = response.status_code
        if code == 200:
            return
        if code == 429:
            raise VirusTotalError("VirusTotal rate limit reached. Try again shortly.", 429)
        if code in (401, 403):
            raise VirusTotalError("VirusTotal rejected the API key.", code)
        if code == 404:
            raise VirusTotalError("VirusTotal analysis not found.", 404)
        raise VirusTotalError(f"VirusTotal returned HTTP {code}.", code)

    def submit_url(self, url) -> str:
        response = self.session.post(
            f"{VT_API_BASE}/urls", headers=self._headers(), data={"url": url}, timeout=self.timeout
        )
        self._check_status(response)
        return response.json()["data"]["id"]

    def fetch_analysis(self, analysis_id) -> dict:
        response = self.session.get(
            f"{VT_API_BASE}/analyses/{analysis_id}", headers=self._headers(), timeout=self.timeout
        )
        self._check_status(response)
        return response.json()["data"]["attributes"]

    def file_report(self, sha256: str) -> FileReport:
        """Look up an attachment hash. Only the SHA-256 is sent, never the file itself."""
        if not self.is_configured():
            return FileReport(sha256, "unconfigured", message="VirusTotal API key is not configured.")
        try:
            response = self.session.get(f"{VT_API_BASE}/files/{sha256}", headers=self._headers(),
                                        timeout=self.timeout)
            if response.status_code == 404:
                return FileReport(sha256, "not_found", message="Not previously seen by VirusTotal.")
            self._check_status(response)
            stats = response.json()["data"]["attributes"].get("last_analysis_stats", {})
            return FileReport(sha256, "completed", malicious=int(stats.get("malicious", 0)),
                              suspicious=int(stats.get("suspicious", 0)), message="Lookup completed.")
        except requests.Timeout:
            return FileReport(sha256, "timeout", message="VirusTotal did not respond in time.")
        except VirusTotalError as exc:
            status = "rate_limited" if exc.status_code == 429 else "error"
            return FileReport(sha256, status, message=str(exc))
        except requests.RequestException:
            return FileReport(sha256, "error", message="Network error while contacting VirusTotal.")

    # -- high-level -----------------------------------------------------------
    def analyze_url(self, url: str) -> UrlReport:
        if not self.is_configured():
            return UrlReport(url=url, status="unconfigured",
                             message="VirusTotal API key is not configured; reputation was not checked.")
        return self._run(url, lambda: self._submit_and_poll(url))

    def refresh(self, url: str, analysis_id: str) -> UrlReport:
        if not self.is_configured():
            return UrlReport(url=url, status="unconfigured", analysis_id=analysis_id,
                             message="VirusTotal API key is not configured.")
        return self._run(url, lambda: self._poll(url, analysis_id))

    def _submit_and_poll(self, url):
        return self._poll(url, self.submit_url(url))

    def _poll(self, url, analysis_id):
        for attempt in range(self.poll_attempts):
            attrs = self.fetch_analysis(analysis_id)
            if attrs.get("status") == "completed":
                return self._report(url, analysis_id, attrs.get("stats", {}))
            if attempt < self.poll_attempts - 1:
                self.sleep(self.poll_delay)
        return UrlReport(url=url, status="pending", analysis_id=analysis_id,
                         message="Analysis is still queued at VirusTotal. Refresh shortly.")

    @staticmethod
    def _report(url, analysis_id, stats) -> UrlReport:
        return UrlReport(
            url=url, status="completed", analysis_id=analysis_id,
            malicious=int(stats.get("malicious", 0)), suspicious=int(stats.get("suspicious", 0)),
            harmless=int(stats.get("harmless", 0)), undetected=int(stats.get("undetected", 0)),
            message="Analysis completed.",
        )

    @staticmethod
    def _run(url, operation) -> UrlReport:
        try:
            return operation()
        except requests.Timeout:
            return UrlReport(url=url, status="timeout", message="VirusTotal did not respond in time.")
        except VirusTotalError as exc:
            status = "rate_limited" if exc.status_code == 429 else "error"
            return UrlReport(url=url, status=status, message=str(exc))
        except requests.RequestException:
            logger.warning("Network error contacting VirusTotal")
            return UrlReport(url=url, status="error", message="Network error while contacting VirusTotal.")
