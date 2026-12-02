"""Unit tests for the pure detection engine. No database, no network."""
from pathlib import Path

from app.services.email_analyzer import (
    analyze_content,
    check_link_mismatch,
    check_url_shorteners,
    extract_links,
    find_suspicious_terms,
    generate_email_hash,
    is_levenshtein_spoof,
    is_lookalike_spoof,
    levenshtein,
    load_lookalike_map,
    load_suspicious_terms,
)

DATA = Path(__file__).resolve().parents[1] / "data"
LOOKALIKE = load_lookalike_map(str(DATA / "lookalike_map.json"))
TERMS = load_suspicious_terms(str(DATA / "suspicious_terms.txt"))


def test_levenshtein_matches_known_values():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3
    assert levenshtein("same", "same") == 0


def test_email_hash_is_deterministic_sha256():
    first = generate_email_hash("a@b.com", "2026-01-01 10:00:00")
    assert first == generate_email_hash("a@b.com", "2026-01-01 10:00:00")
    assert len(first) == 64
    assert first != generate_email_hash("a@b.com", "2026-01-01 10:00:01")


def test_extract_links_strips_trailing_punctuation_and_dedupes():
    text = "Visit https://example.com/login. Or https://example.com/login, or (https://bit.ly/x)."
    assert extract_links(text) == ["https://example.com/login", "https://bit.ly/x"]


def test_lookalike_detects_zero_for_o_substitution():
    # '0' is mapped to 'o' in lookalike_map.json, so ce0 mimics ceo
    flagged, match = is_lookalike_spoof("ce0@company.com", ["ceo@company.com"], LOOKALIKE)
    assert flagged and match == "ceo@company.com"


def test_lookalike_ignores_unrelated_senders():
    flagged, _ = is_lookalike_spoof("alice@company.com", ["ceo@company.com"], LOOKALIKE)
    assert not flagged


def test_levenshtein_detects_small_edit_distance():
    flagged, match = is_levenshtein_spoof("ceo_@company.com", ["ceo@company.com"])
    assert flagged and match == "ceo@company.com"


def test_levenshtein_does_not_flag_different_people():
    flagged, _ = is_levenshtein_spoof("rebecca@company.com", ["ceo@company.com"])
    assert not flagged


def test_all_matching_terms_are_returned_not_just_the_first():
    terms = ["invoice", "payment", "urgent", "bank"]
    hits = find_suspicious_terms("Urgent invoice", "Your payment is due", terms)
    assert hits == ["invoice", "payment", "urgent"]


def test_term_matching_respects_word_boundaries():
    assert find_suspicious_terms("information", "", ["info"]) == []
    assert find_suspicious_terms("more info here", "", ["info"]) == ["info"]


def test_term_matching_ignores_html_markup():
    assert find_suspicious_terms("", "<p><b>invoice</b></p>", ["invoice"]) == ["invoice"]


def test_link_mismatch_flags_visible_text_pointing_elsewhere():
    body = '<a href="https://evil.example/login">https://bank.example.com</a>'
    findings = check_link_mismatch(body)
    assert len(findings) == 1
    assert findings[0].category == "link_mismatch" and findings[0].severity == "high"


def test_matching_link_is_not_flagged():
    body = '<a href="https://bank.example.com/account">https://bank.example.com</a>'
    assert check_link_mismatch(body) == []


def test_url_shortener_detection_uses_hostname_not_substring():
    assert len(check_url_shorteners(["https://bit.ly/abc"])) == 1
    assert check_url_shorteners(["https://notbit.ly.example.org/abc"]) == []


def test_analysis_without_baseline_skips_spoof_check_explicitly():
    result = analyze_content("ceo@company.com", "Hello", "Just checking in",
                             [], TERMS, LOOKALIKE)
    assert result.spoof_method is None
    assert any("baseline" in f.message for f in result.findings)


def test_analysis_flags_lookalike_sender_against_trusted_list():
    result = analyze_content("ce0@company.com", "Quarterly report", "See attached",
                             ["ceo@company.com"], TERMS, LOOKALIKE)
    assert result.spoof_method == "lookalike"
    assert result.spoof_match == "ceo@company.com"


def test_trusted_sender_is_never_flagged_as_spoof():
    result = analyze_content("ceo@company.com", "Hi", "Hello", ["ceo@company.com"], TERMS, LOOKALIKE)
    assert result.is_known_sender and result.spoof_method is None


def test_full_phishing_sample_produces_expected_signals():
    body = ('<p>Your account is suspended. Verify your identity now.</p>'
            '<a href="https://www.eicar.org/download/eicar.com.txt">https://secure-payment.com</a>'
            '<a href="https://tinyurl.com/safadsecuenn">https://tinyurl.com/safadsecuenn</a>')
    result = analyze_content("security@company.com", "Urgent action required", body,
                             ["security@company.com"], TERMS, LOOKALIKE)
    categories = {f.category for f in result.findings}
    assert {"link_mismatch", "url_shortener", "suspicious_term"} <= categories
    assert "verify" in result.matched_terms and "urgent action" in result.matched_terms
