from app.services.email_analyzer import AnalysisResult, Finding
from app.services.threat_scoring import assess
from app.services.url_analyzer import UrlReport


def _result(**kwargs):
    base = dict(sender="a@b.com", subject="", findings=[], links=[], matched_terms=[],
                spoof_method=None, spoof_match=None)
    base.update(kwargs)
    return AnalysisResult(**base)


def test_clean_email_is_safe_with_zero_risk():
    verdict = assess(_result(findings=[Finding("link_detected", "info", "1 link")]), [])
    assert verdict.classification == "safe" and verdict.risk_score == 0


def test_suspicious_keywords_make_email_suspicious():
    verdict = assess(_result(matched_terms=["invoice"],
                             findings=[Finding("suspicious_term", "medium", "x")]), [])
    assert verdict.classification == "suspicious" and verdict.risk_score == 5


def test_spoofing_takes_precedence_over_suspicious():
    verdict = assess(_result(spoof_method="lookalike"), [])
    assert verdict.classification == "spoofed" and verdict.risk_score == 40


def test_malicious_url_overrides_everything():
    report = UrlReport(url="https://x.example", status="completed", malicious=3)
    verdict = assess(_result(spoof_method="levenshtein"), [report])
    assert verdict.classification == "malicious"
    assert verdict.risk_score == 80  # 30 spoof + 50 malicious URL


def test_score_is_capped_at_100():
    reports = [UrlReport(url=f"https://x{i}.example", status="completed", malicious=1) for i in range(5)]
    assert assess(_result(spoof_method="lookalike"), reports).risk_score == 100
