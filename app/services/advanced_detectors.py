"""Five additional detectors. All are pure functions (no I/O, no database).

1. Reply-To / Return-Path mismatch      4. Suspicious URL structure
2. Payment-change fraud language        5. (VirusTotal file lookup lives in url_analyzer)
3. Homoglyph and punycode spoofing
"""
import ipaddress
import re
import unicodedata
from email.utils import parseaddr
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.services.common import Finding, registrable_label

HOMOGLYPH_SCRIPTS = frozenset({"LATIN", "CYRILLIC", "GREEK"})
PUNYCODE_MARKER = "xn--"
MAX_HOMOGLYPH_FINDINGS = 3


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


# ------------------------------------------------------------------ 1. header mismatch
def check_header_mismatch(sender: str, reply_to=None, return_path=None) -> list[Finding]:
    """Replies or bounces routed to a different domain than the visible sender.
    Reply-To is a stronger signal than Return-Path, which often differs legitimately (bulk mail)."""
    sender_domain = _domain(sender.lower())
    findings = []
    for label, value, severity in (("Reply-To", reply_to, "medium"), ("Return-Path", return_path, "low")):
        _, address = parseaddr(value or "")
        address = address.lower()
        if "@" not in address:  # empty bounce addresses such as <> are ignored
            continue
        if _domain(address) != sender_domain:
            findings.append(Finding("header_mismatch", severity,
                                    f"{label} '{address}' routes replies outside the sender domain '{sender_domain}'"))
    return findings


# ------------------------------------------------------------------ 2. payment-change language
def check_payment_fraud(subject: str, body: str, phrases) -> list[Finding]:
    text = f"{subject or ''} {BeautifulSoup(body or '', 'html.parser').get_text(' ')}".lower()
    return [Finding("payment_fraud", "high", f"Payment-change language: '{phrase}'")
            for phrase in phrases if re.search(rf"(?<!\w){re.escape(phrase)}(?!\w)", text)]


# ------------------------------------------------------------------ 3. homoglyphs and punycode
def _scripts_in(token: str) -> set:
    scripts = set()
    for char in token:
        name = unicodedata.name(char, "")
        if name and name.split()[0] in HOMOGLYPH_SCRIPTS:
            scripts.add(name.split()[0])
    return scripts


def check_homoglyphs(where: str, text: str) -> list[Finding]:
    """Flag words mixing Latin with Cyrillic or Greek letters, e.g. 'раураl' (Cyrillic р and а)."""
    findings = []
    for token in re.findall(r"[^\W\d_]+", text or ""):
        if len(_scripts_in(token)) > 1:
            findings.append(Finding("homoglyph", "high", f"Mixed alphabets in {where}: '{token}'"))
            if len(findings) >= MAX_HOMOGLYPH_FINDINGS:
                break
    return findings


def check_punycode(domain: str) -> list[Finding]:
    if domain and PUNYCODE_MARKER in domain.lower():
        return [Finding("homoglyph", "high",
                        f"Internationalised (punycode) domain '{domain}' may imitate another domain")]
    return []


# ------------------------------------------------------------------ 4. URL structure
def check_url_structure(url: str, brands) -> list[Finding]:
    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return [Finding("url_structure", "high", f"Malformed URL: {url}")]
    if not host:
        return []

    findings = []
    if parsed.username or "@" in parsed.netloc:
        findings.append(Finding("url_structure", "high",
                                f"URL hides its real destination with '@' (credential trick): {url}"))
    try:
        ipaddress.ip_address(host)
        findings.append(Finding("url_structure", "high", f"URL uses a raw IP address: {host}"))
    except ValueError:
        pass

    labels = host.split(".")
    if len(labels) >= 5:
        findings.append(Finding("url_structure", "medium", f"URL has many subdomains: {host}"))

    registrable = registrable_label(host)
    for brand in brands:
        appears = any(brand in re.split(r"[-_]", label) for label in labels)
        if appears and registrable != brand:
            findings.append(Finding("url_structure", "high",
                                    f"Brand '{brand}' appears in a domain that is not {brand}: {host}"))
            break
    return findings
