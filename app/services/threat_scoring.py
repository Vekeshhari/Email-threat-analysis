"""Turns detector output and VirusTotal results into a classification and a 0-100 score."""
from dataclasses import dataclass

CLASSIFICATIONS = ("safe", "suspicious", "spoofed", "malicious")

SPOOF_POINTS = {"lookalike": 40, "levenshtein": 30, "domain_lookalike": 35, "display_name": 40}
SCORE_WEIGHTS = {
    "suspicious_term_each": 5, "suspicious_term_cap": 25,
    "link_mismatch_each": 25, "link_mismatch_cap": 50,
    "shortener_each": 10, "shortener_cap": 20,
    "auth_failure_each": 20, "auth_failure_cap": 40,
    "attachment_high_each": 40, "attachment_high_cap": 60,
    "attachment_medium_each": 10, "attachment_medium_cap": 20,
    "header_each": 15, "header_cap": 30,
    "payment_each": 20, "payment_cap": 40,
    "homoglyph_each": 30, "homoglyph_cap": 60,
    "url_structure_each": 25, "url_structure_cap": 50,
    "malicious_url_each": 50, "malicious_url_cap": 100,
    "suspicious_url_each": 15, "suspicious_url_cap": 30,
}


@dataclass(frozen=True)
class ThreatAssessment:
    classification: str
    risk_score: int
    issue_count: int


def _count(findings, category, severities=None):
    return sum(1 for f in findings
               if f.category == category and (severities is None or f.severity in severities))


def assess(result, url_reports) -> ThreatAssessment:
    w = SCORE_WEIGHTS
    findings = result.findings
    score = min(w["suspicious_term_each"] * len(result.matched_terms), w["suspicious_term_cap"])
    score += min(w["link_mismatch_each"] * _count(findings, "link_mismatch"), w["link_mismatch_cap"])
    score += min(w["shortener_each"] * _count(findings, "url_shortener"), w["shortener_cap"])
    score += SPOOF_POINTS.get(result.spoof_method, 0)
    score += min(w["header_each"] * _count(findings, "header_mismatch", ("medium", "high")), w["header_cap"])
    score += min(w["payment_each"] * _count(findings, "payment_fraud"), w["payment_cap"])
    score += min(w["homoglyph_each"] * _count(findings, "homoglyph", ("high",)), w["homoglyph_cap"])
    score += min(w["url_structure_each"] * _count(findings, "url_structure", ("high",)), w["url_structure_cap"])
    score += min(w["auth_failure_each"] * _count(findings, "authentication", ("medium", "high")),
                 w["auth_failure_cap"])
    score += min(w["attachment_high_each"] * _count(findings, "attachment", ("high",)), w["attachment_high_cap"])
    score += min(w["attachment_medium_each"] * _count(findings, "attachment", ("medium",)),
                 w["attachment_medium_cap"])

    malicious_urls = [r for r in url_reports if r.malicious > 0]
    suspicious_urls = [r for r in url_reports if r.malicious == 0 and r.suspicious > 0]
    score += min(w["malicious_url_each"] * len(malicious_urls), w["malicious_url_cap"])
    score += min(w["suspicious_url_each"] * len(suspicious_urls), w["suspicious_url_cap"])
    score = min(100, score)

    actionable = sum(1 for f in findings if f.severity in ("medium", "high"))
    issue_count = actionable + len(malicious_urls) + len(suspicious_urls)

    dangerous_attachment = _count(findings, "attachment", ("high",)) > 0
    if malicious_urls or dangerous_attachment:
        classification = "malicious"
    elif result.spoof_method:
        classification = "spoofed"
    elif issue_count:
        classification = "suspicious"
    else:
        classification = "safe"
    return ThreatAssessment(classification, score, issue_count)
