"""Tests for the five newest detectors. Pure functions: no database, no network."""
from pathlib import Path

import pytest

from app.services.advanced_detectors import (
    check_header_mismatch,
    check_homoglyphs,
    check_payment_fraud,
    check_punycode,
    check_url_structure,
)
from app.services.common import load_lines
from app.services.email_analyzer import analyze_content, load_lookalike_map, load_suspicious_terms
from app.services.threat_scoring import assess

DATA = Path(__file__).resolve().parents[1] / "data"
LOOKALIKE = load_lookalike_map(str(DATA / "lookalike_map.json"))
TERMS = load_suspicious_terms(str(DATA / "suspicious_terms.txt"))
PHRASES = load_lines(str(DATA / "payment_fraud_phrases.txt"))
BRANDS = load_lines(str(DATA / "brands.txt"))
CYRILLIC_RA = "\u0440"  # Cyrillic small letter er, looks like Latin 'p'
CYRILLIC_A = "\u0430"   # Cyrillic small letter a, looks like Latin 'a'


# ------------------------------------------------------------ 1. Reply-To / Return-Path
def test_reply_to_on_different_domain_is_medium():
    findings = check_header_mismatch("billing@vendor.com", reply_to="attacker@gmail.com")
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_reply_to_on_same_domain_is_fine():
    assert check_header_mismatch("billing@vendor.com", reply_to="accounts@vendor.com") == []


def test_empty_bounce_return_path_is_ignored():
    assert check_header_mismatch("billing@vendor.com", return_path="<>") == []


def test_return_path_mismatch_is_low_severity_only():
    findings = check_header_mismatch("billing@vendor.com", return_path="bounce@mailer.net")
    assert findings[0].severity == "low"


def test_reply_to_mismatch_is_scored_as_header_signal():
    result = analyze_content("billing@vendor.com", "Lunch", "See you there", [], TERMS, LOOKALIKE,
                             reply_to="attacker@gmail.com")
    assert any(f.category == "header_mismatch" for f in result.findings)
    assert assess(result, []).risk_score == 15


# ------------------------------------------------------------ 2. payment-change language
def test_payment_change_phrase_is_detected_and_high_severity():
    findings = check_payment_fraud("Update", "Please note our bank details have changed. Use the new account number.",
                                   PHRASES)
    phrases = {f.message for f in findings}
    assert any("bank details have changed" in m for m in phrases)
    assert all(f.severity == "high" for f in findings)


def test_payment_fraud_makes_an_email_suspicious_even_with_clean_sender():
    result = analyze_content("finance@vendor.com", "Account update",
                             "Change of bank details: please transfer to the updated IBAN.",
                             [], TERMS, LOOKALIKE, payment_phrases=PHRASES)
    verdict = assess(result, [])
    assert verdict.classification == "suspicious" and verdict.risk_score >= 20


def test_ordinary_payment_email_is_not_flagged_as_fraud():
    assert check_payment_fraud("Receipt", "Thanks, your payment was received.", PHRASES) == []


# ------------------------------------------------------------ 3. homoglyphs and punycode
def test_mixed_alphabet_word_is_flagged():
    fake = f"{CYRILLIC_RA}{CYRILLIC_A}yPal"  # 'раyPal' with two Cyrillic letters
    findings = check_homoglyphs("the sender domain", fake)
    assert findings and findings[0].severity == "high"


def test_pure_latin_and_pure_cyrillic_words_are_not_flagged():
    assert check_homoglyphs("the subject", "PayPal") == []
    assert check_homoglyphs("the subject", "\u043f\u0440\u0438\u0432\u0435\u0442") == []


def test_punycode_domain_is_flagged():
    assert check_punycode("xn--pypal-4ve.com")[0].category == "homoglyph"
    assert check_punycode("paypal.com") == []


def test_homoglyph_in_sender_domain_is_reported_by_analysis():
    spoofed_domain = f"{CYRILLIC_RA}ayPal.com"
    result = analyze_content(f"help@{spoofed_domain}", "Verify", "Hi", [], TERMS, LOOKALIKE)
    assert any(f.category == "homoglyph" for f in result.findings)


# ------------------------------------------------------------ 4. URL structure
def test_raw_ip_address_url_is_flagged():
    findings = check_url_structure("http://192.168.4.7/login", BRANDS)
    assert any("raw IP" in f.message for f in findings)


def test_at_sign_credential_trick_is_flagged():
    findings = check_url_structure("https://bank.com@evil.ru/login", BRANDS)
    assert any("'@'" in f.message for f in findings)


def test_brand_inside_unrelated_domain_is_flagged():
    findings = check_url_structure("https://paypal.secure-login.xyz/verify", BRANDS)
    assert any("paypal" in f.message for f in findings)


def test_brand_with_hyphen_in_registrable_domain_is_flagged():
    assert check_url_structure("https://paypal-verify.com/x", BRANDS)


@pytest.mark.parametrize("url", ["https://www.paypal.com/signin", "https://mail.google.com/", "https://paypal.com.au/"])
def test_legitimate_brand_domains_are_not_flagged(url):
    assert check_url_structure(url, BRANDS) == []


def test_excessive_subdomains_are_medium():
    findings = check_url_structure("https://a.b.c.d.example.com/x", BRANDS)
    assert findings and findings[0].severity == "medium"


def test_url_structure_contributes_to_risk_score():
    result = analyze_content("news@example.org", "Hello there", "Click http://10.0.0.5/login", [], TERMS, LOOKALIKE,
                             brands=BRANDS)
    assert assess(result, []).risk_score >= 25
