"""Pure detection engine. Nothing here touches the database or the network.

Original detectors (ported from mail_analyzer.py): Levenshtein and lookalike-character
sender checks, keyword scanning, link mismatch, URL shorteners, SHA-256 hashing.

Added in earlier rounds: look-alike sender domains, display-name impersonation,
SPF/DKIM/DMARC results, attachment risk. Added now: Reply-To/Return-Path mismatch,
payment-change fraud language, homoglyph/punycode, and suspicious URL structure.
"""
import hashlib
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from app.services.advanced_detectors import (
    check_header_mismatch,
    check_homoglyphs,
    check_payment_fraud,
    check_punycode,
    check_url_structure,
)
from app.services.common import Finding, registrable_label

try:  # python-Levenshtein is optional; the fallback keeps the engine portable
    from Levenshtein import distance as _c_distance
except ImportError:  # pragma: no cover
    _c_distance = None

LINK_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
TRAILING_PUNCTUATION = ").,;:!?]}>'\""
URL_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "buff.ly")
EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)

RISKY_EXECUTABLE = frozenset({"exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe",
                              "ps1", "hta", "lnk", "dll", "jar", "msi", "reg", "iso", "img"})
RISKY_MACRO = frozenset({"docm", "xlsm", "pptm"})
INNOCUOUS_EXTENSIONS = frozenset({"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg",
                                  "jpeg", "png", "gif", "txt", "csv", "zip"})
ROLE_TERMS = ("ceo", "cfo", "cto", "coo", "president", "chairman", "managing director",
              "hr", "payroll", "finance", "it support", "administrator")


@dataclass(frozen=True)
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str


@dataclass
class AnalysisResult:
    sender: str
    subject: str
    findings: list = field(default_factory=list)
    links: list = field(default_factory=list)
    matched_terms: list = field(default_factory=list)
    spoof_method: str | None = None  # lookalike | levenshtein | domain_lookalike | display_name
    spoof_match: str | None = None
    is_known_sender: bool = False
    baseline_size: int = 0
    authentication: dict | None = None


# ------------------------------------------------------------------ resources
@lru_cache(maxsize=8)
def load_suspicious_terms(path: str) -> tuple:
    with open(path, encoding="utf-8") as fh:
        return tuple(line.strip().lower() for line in fh if line.strip())


@lru_cache(maxsize=8)
def load_lookalike_map(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


# ------------------------------------------------------------------ generic helpers
def levenshtein(a: str, b: str) -> int:
    if _c_distance is not None:
        return _c_distance(a, b)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def generate_email_hash(email_id: str, timestamp: str) -> str:
    return hashlib.sha256((email_id + timestamp).encode()).hexdigest()


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def plain_text(body: str) -> str:
    return BeautifulSoup(body or "", "html.parser").get_text(" ")


def extract_links(text: str) -> list[str]:
    links: list[str] = []
    for match in LINK_PATTERN.findall(text or ""):
        url = match.rstrip(TRAILING_PUNCTUATION)
        if url and url not in links:
            links.append(url)
    return links


def _similar_char(a: str, b: str, lookalike_map: dict) -> bool:
    return b in lookalike_map.get(a.lower(), [])


def _lookalike_similar(a: str, b: str, lookalike_map: dict) -> bool:
    """Same similarity rule as the original username check, applied to any label."""
    if not a or not b:
        return False
    threshold = 0.90 if len(a) <= 6 else 0.80
    matches = sum(a[i] == b[i] or _similar_char(a[i], b[i], lookalike_map) for i in range(min(len(a), len(b))))
    return matches / max(len(a), len(b)) >= threshold


# ------------------------------------------------------------------ link checks
def check_link_mismatch(body: str) -> list[Finding]:
    findings = []
    soup = BeautifulSoup(body or "", "html.parser")
    for anchor in soup.find_all("a", href=True):
        display = anchor.get_text().strip()
        actual = anchor["href"].strip()
        if not display:
            continue
        mismatch = display != actual and not actual.startswith(display)
        domain_mismatch = display.lower().startswith(("http://", "https://")) and _host(display) != _host(actual)
        if mismatch or domain_mismatch:
            findings.append(Finding("link_mismatch", "high", f"Link text '{display}' points to '{actual}'"))
    return findings


def check_url_shorteners(links: list[str]) -> list[Finding]:
    findings = []
    for url in links:
        host = _host(url)
        if any(host == s or host.endswith("." + s) for s in URL_SHORTENERS):
            findings.append(Finding("url_shortener", "medium", f"URL shortener used: {url}"))
    return findings


# ------------------------------------------------------------------ content checks
def find_suspicious_terms(subject: str, body: str, terms) -> list[str]:
    """Return every matching term (the legacy code stopped at the first hit)."""
    text = f"{subject or ''} {plain_text(body)}".lower()
    hits = []
    for term in terms:
        if term in hits:
            continue
        if re.search(rf"(?<!\w){re.escape(term)}(?!\w)", text):
            hits.append(term)
    return hits


# ------------------------------------------------------------------ local-part spoofing (original)
def is_lookalike_spoof(email_id: str, known_emails, lookalike_map: dict):
    username = email_id.split("@")[0].lower()
    for known in known_emails:
        if known.lower() == email_id.lower():
            continue
        known_user = known.split("@")[0].lower()
        if not username or not known_user:
            continue
        threshold = 0.90 if len(username) <= 6 else 0.80
        min_len = min(len(username), len(known_user))
        matches = sum(
            username[i] == known_user[i] or _similar_char(username[i], known_user[i], lookalike_map)
            for i in range(min_len)
        )
        if matches / max(len(username), len(known_user)) >= threshold:
            return True, known
    return False, None


def is_levenshtein_spoof(email_id: str, known_emails):
    username = email_id.split("@")[0].lower()
    threshold = max(1, int(len(username) * 0.25))
    for known in known_emails:
        if known.lower() == email_id.lower():
            continue
        if levenshtein(username, known.split("@")[0].lower()) <= threshold:
            return True, known
    return False, None


# ------------------------------------------------------------------ domain spoofing
def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower() if "@" in address else ""


def is_domain_lookalike(sender_domain: str, known_domains, lookalike_map: dict):
    """Return (flagged, matched_known_domain, reason) for a sender domain that imitates a trusted one."""
    if not sender_domain:
        return False, None, None
    base = registrable_label(sender_domain)
    for known in known_domains:
        if known == sender_domain or sender_domain.endswith("." + known):
            continue  # exact trusted domain, or a legitimate subdomain such as mail.company.com
        known_base = registrable_label(known)
        if not base or not known_base:
            continue
        if base == known_base:
            return True, known, "uses the same name on a different domain or TLD"
        if levenshtein(base, known_base) <= max(1, int(len(known_base) * 0.2)):
            return True, known, "has a very similar domain name"
        if base.startswith(known_base) and base[len(known_base):len(known_base) + 1] in ("-", "_", "."):
            return True, known, "adds words to a trusted brand name"
        if _lookalike_similar(base, known_base, lookalike_map):
            return True, known, "uses lookalike characters"
    return False, None, None


# ------------------------------------------------------------------ display-name impersonation
def check_display_name(display_name: str, sender: str, known_domains):
    """Return (findings, mismatched_address). Catches 'CEO <attacker@evil.ru>' style spoofing."""
    findings: list[Finding] = []
    if not display_name:
        return findings, None
    embedded = [address.lower() for address in EMAIL_IN_TEXT.findall(display_name)]
    mismatched = next((a for a in embedded if a != sender), None)
    if mismatched:
        findings.append(Finding("display_name", "high",
                                f"Display name shows '{mismatched}' but the message was sent from '{sender}'"))
    lowered = display_name.lower()
    claimed = next((t for t in ROLE_TERMS if re.search(rf"\b{re.escape(t)}\b", lowered)), None)
    if claimed and _domain(sender) not in known_domains:
        findings.append(Finding("display_name", "medium",
                                f"Display name claims the role '{claimed}' from an unverified address"))
    return findings, mismatched


# ------------------------------------------------------------------ authentication
def parse_authentication_results(header: str | None) -> dict | None:
    if not header:
        return None
    results: dict = {}
    for mechanism, value in AUTH_PATTERN.findall(header):
        results.setdefault(mechanism.lower(), value.lower())
    return results or None


def check_authentication(auth: dict | None) -> list[Finding]:
    if auth is None:
        return [Finding("authentication", "info",
                        "No Authentication-Results header; SPF, DKIM and DMARC could not be verified")]
    severity = {"dmarc": "high", "dkim": "high", "spf": "medium"}
    findings = []
    for mechanism, value in auth.items():
        if value in ("fail", "softfail", "permerror"):
            findings.append(Finding("authentication", severity.get(mechanism, "medium"),
                                    f"{mechanism.upper()} check {value}: the sender may not be authorised"))
    return findings


# ------------------------------------------------------------------ attachments
def classify_attachment(filename: str):
    """Return (risk_level, reason). Hashes are stored; file contents are never executed."""
    parts = (filename or "").lower().split(".")
    if len(parts) >= 3 and parts[-1] in RISKY_EXECUTABLE | RISKY_MACRO and parts[-2] in INNOCUOUS_EXTENSIONS:
        return "high", f"double extension disguises '.{parts[-1]}' as '.{parts[-2]}'"
    extension = parts[-1] if len(parts) > 1 else ""
    if extension in RISKY_EXECUTABLE:
        return "high", f"executable file type '.{extension}'"
    if extension in RISKY_MACRO:
        return "medium", f"macro-enabled Office file '.{extension}'"
    return "low", "no risk indicators"


def check_attachments(attachments) -> list[Finding]:
    findings = []
    for attachment in attachments:
        level, reason = classify_attachment(attachment.filename)
        if level != "low":
            findings.append(Finding("attachment", level, f"{attachment.filename}: {reason}"))
    return findings


# ------------------------------------------------------------------ orchestration
def analyze_content(sender, subject, body, known_senders, suspicious_terms, lookalike_map, *,
                    display_name: str = "", auth_header: str | None = None, attachments=(),
                    reply_to: str | None = None, return_path: str | None = None,
                    payment_phrases=(), brands=()) -> AnalysisResult:
    """Run every detector and return structured findings. No side effects."""
    sender = sender.lower()
    known = [k.lower() for k in known_senders]
    known_domains = {_domain(k) for k in known}
    result = AnalysisResult(sender=sender, subject=subject or "", baseline_size=len(known))
    findings = result.findings

    # Links and URLs
    links = extract_links(body)
    result.links = links
    if links:
        findings.append(Finding("link_detected", "info", f"{len(links)} link(s) found in the message"))
    findings.extend(check_link_mismatch(body))
    findings.extend(check_url_shorteners(links))
    for url in links:
        findings.extend(check_url_structure(url, brands))
        findings.extend(check_punycode(_host(url)))
        findings.extend(check_homoglyphs("a link", _host(url)))

    # Headers and authentication
    result.authentication = parse_authentication_results(auth_header)
    findings.extend(check_authentication(result.authentication))
    findings.extend(check_header_mismatch(sender, reply_to, return_path))
    findings.extend(check_attachments(attachments))

    # Sender identity
    findings.extend(check_punycode(_domain(sender)))
    findings.extend(check_homoglyphs("the sender domain", _domain(sender)))
    findings.extend(check_homoglyphs("the display name", display_name))
    display_findings, displayed_address = check_display_name(display_name, sender, known_domains)
    findings.extend(display_findings)
    if displayed_address:
        result.spoof_method, result.spoof_match = "display_name", displayed_address

    if sender in known:
        result.is_known_sender = True
        findings.append(Finding("trusted_sender", "info", "Sender is on your trusted list"))
    elif not known:
        findings.append(Finding("spoofing", "info",
                                "No trusted-sender baseline yet, so sender-lookalike comparison was skipped"))
    else:
        flagged, match = is_lookalike_spoof(sender, known, lookalike_map)
        method = "lookalike"
        if not flagged:
            flagged, match = is_levenshtein_spoof(sender, known)
            method = "levenshtein"
        if not flagged:
            domain_flag, domain_match, reason = is_domain_lookalike(_domain(sender), known_domains, lookalike_map)
            if domain_flag:
                flagged, method = True, "domain_lookalike"
                match = next(k for k in known if _domain(k) == domain_match)
                findings.append(Finding("spoofing", "high",
                                        f"Sender domain '{_domain(sender)}' {reason} of trusted domain '{domain_match}'"))
        if flagged and method in ("lookalike", "levenshtein"):
            detail = "lookalike characters" if method == "lookalike" else "small edit distance"
            findings.append(Finding("spoofing", "high",
                                    f"'{sender}' resembles trusted sender '{match}' ({detail})"))
        if flagged and result.spoof_method is None:
            result.spoof_method, result.spoof_match = method, match

    # Content
    findings.extend(check_payment_fraud(subject, body, payment_phrases))
    findings.extend(check_homoglyphs("the subject", subject))
    result.matched_terms = find_suspicious_terms(subject, body, suspicious_terms)
    for term in result.matched_terms:
        findings.append(Finding("suspicious_term", "medium", f"Suspicious keyword: '{term}'"))
    return result
