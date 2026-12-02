"""Tests for domain look-alike, display-name impersonation, SPF/DKIM/DMARC and attachment checks.
Pure functions only: no database and no network."""
from email.message import EmailMessage
from pathlib import Path

import pytest

from app.services.email_analyzer import (
    AttachmentInfo,
    analyze_content,
    check_attachments,
    check_authentication,
    check_display_name,
    classify_attachment,
    is_domain_lookalike,
    load_lookalike_map,
    load_suspicious_terms,
    parse_authentication_results,
    registrable_label,
)
from app.services.threat_scoring import assess
from app.services.eml_parser import parse_eml

DATA = Path(__file__).resolve().parents[1] / "data"
LOOKALIKE = load_lookalike_map(str(DATA / "lookalike_map.json"))
TERMS = load_suspicious_terms(str(DATA / "suspicious_terms.txt"))


# ---------------------------------------------------------------- domain look-alikes
@pytest.mark.parametrize("sender_domain", ["company-support.com", "company-security.com", "company.co"])
def test_brand_with_added_words_or_other_tld_is_flagged(sender_domain):
    flagged, match, _reason = is_domain_lookalike(sender_domain, ["company.com"], LOOKALIKE)
    assert flagged and match == "company.com"


def test_character_substitution_in_domain_is_flagged():
    flagged, _, reason = is_domain_lookalike("c0mpany.com", ["company.com"], LOOKALIKE)
    assert flagged and reason


def test_legitimate_subdomain_is_not_flagged():
    assert not is_domain_lookalike("mail.company.com", ["company.com"], LOOKALIKE)[0]


def test_unrelated_domain_is_not_flagged():
    assert not is_domain_lookalike("vendor-partner.org", ["company.com"], LOOKALIKE)[0]


def test_registrable_label_handles_country_second_level_domains():
    assert registrable_label("mail.company.co.uk") == "company"
    assert registrable_label("company-support.com") == "company-support"


def test_domain_spoof_is_reported_as_spoofed_by_analysis():
    result = analyze_content("payroll@company-support.com", "Salary update", "Please review",
                             ["hr@company.com"], TERMS, LOOKALIKE)
    assert result.spoof_method == "domain_lookalike"
    assert assess(result, []).classification == "spoofed"


# ---------------------------------------------------------------- display-name impersonation
def test_display_name_showing_a_different_address_is_high_severity():
    findings, mismatch = check_display_name("ceo@company.com", "attacker@evil.ru", {"company.com"})
    assert mismatch == "ceo@company.com"
    assert findings[0].severity == "high"


def test_role_claim_from_unverified_domain_is_medium():
    findings, mismatch = check_display_name("CEO John Smith", "john.s@gmail.com", {"company.com"})
    assert mismatch is None
    assert findings and findings[0].severity == "medium" and "ceo" in findings[0].message


def test_role_claim_from_trusted_domain_is_not_flagged():
    findings, _ = check_display_name("CEO John Smith", "john@company.com", {"company.com"})
    assert findings == []


def test_display_name_spoof_sets_spoof_method():
    result = analyze_content("attacker@evil.ru", "Hi", "Hello", [], TERMS, LOOKALIKE,
                             display_name="ceo@company.com")
    assert result.spoof_method == "display_name" and result.spoof_match == "ceo@company.com"


# ---------------------------------------------------------------- SPF / DKIM / DMARC
def test_authentication_results_are_parsed():
    header = "mx.google.com; spf=pass smtp.mailfrom=x; dkim=fail header.i=@x; dmarc=FAIL (p=reject)"
    assert parse_authentication_results(header) == {"spf": "pass", "dkim": "fail", "dmarc": "fail"}


def test_failed_dmarc_is_high_severity_and_passing_spf_is_silent():
    findings = check_authentication({"spf": "pass", "dmarc": "fail"})
    assert [(f.category, f.severity) for f in findings] == [("authentication", "high")]


def test_missing_authentication_header_is_informational():
    findings = check_authentication(parse_authentication_results(None))
    assert findings[0].severity == "info"


def test_authentication_failures_raise_risk_score():
    result = analyze_content("news@example.org", "Hello there", "Lunch on Friday?", [], TERMS, LOOKALIKE,
                             auth_header="spf=fail; dkim=fail; dmarc=fail")
    verdict = assess(result, [])
    assert verdict.risk_score == 40 and verdict.classification == "suspicious"


# ---------------------------------------------------------------- attachments
@pytest.mark.parametrize("name,level", [
    ("invoice.pdf.exe", "high"),
    ("setup.exe", "high"),
    ("update.scr", "high"),
    ("budget.xlsm", "medium"),
    ("report.pdf", "low"),
    ("photo.jpg", "low"),
])
def test_attachment_risk_levels(name, level):
    assert classify_attachment(name)[0] == level


def test_double_extension_reason_is_explicit():
    level, reason = classify_attachment("invoice.pdf.exe")
    assert level == "high" and "double extension" in reason


def test_dangerous_attachment_makes_scan_malicious():
    attachment = AttachmentInfo("invoice.pdf.exe", "application/octet-stream", 1024, "a" * 64)
    result = analyze_content("billing@vendor.com", "Invoice", "See attached", [], TERMS, LOOKALIKE,
                             attachments=[attachment])
    assert assess(result, []).classification == "malicious"
    assert check_attachments([attachment])[0].category == "attachment"


# ---------------------------------------------------------------- .eml with headers and attachments
def test_eml_parsing_extracts_display_name_auth_and_attachments():
    msg = EmailMessage()
    msg["From"] = '"CFO Office" <cfo@company.com>'
    msg["Subject"] = "Wire instructions"
    msg["Date"] = "Mon, 01 Jun 2026 10:00:00 +0000"
    msg["Authentication-Results"] = "mx.example; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content("Please see the attached file.")
    msg.add_attachment(b"MZ-fake-bytes", maintype="application", subtype="octet-stream",
                       filename="invoice.pdf.exe")
    parsed = parse_eml(msg.as_bytes())
    assert parsed.display_name == "CFO Office"
    assert parsed.auth_header and "dmarc=pass" in parsed.auth_header
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "invoice.pdf.exe"
    assert len(parsed.attachments[0].sha256) == 64
