"""Orchestrates an analysis: pure detectors -> VirusTotal -> transactional persistence."""
from datetime import date, timedelta
from email.utils import parseaddr

from flask import current_app

from app.database import repositories as repo
from app.database.db import transaction
from app.services.common import Finding, load_lines
from app.services.email_analyzer import (
    analyze_content,
    classify_attachment,
    generate_email_hash,
    load_lookalike_map,
    load_suspicious_terms,
)
from app.services.threat_scoring import assess
from app.services.url_analyzer import VirusTotalClient, validate_url
from app.utils.validators import ValidationError, normalize_email, validate_email_address

TS_FORMAT = "%Y-%m-%d %H:%M:%S"
MAX_BODY_CHARS = 200_000
BODY_EXCERPT_CHARS = 2000
MAX_FILE_CHECKS = 5  # VirusTotal file lookups per message, to respect free-tier quotas


def get_vt_client() -> VirusTotalClient:
    cfg = current_app.config
    return VirusTotalClient(
        api_key=cfg["VIRUSTOTAL_API_KEY"],
        timeout=cfg["VIRUSTOTAL_TIMEOUT"],
        poll_attempts=cfg["VT_POLL_ATTEMPTS"],
        poll_delay=cfg["VT_POLL_DELAY"],
    )


def _resources():
    cfg = current_app.config
    return {
        "terms": load_suspicious_terms(cfg["SUSPICIOUS_TERMS_FILE"]),
        "lookalike": load_lookalike_map(cfg["LOOKALIKE_MAP_FILE"]),
        "phrases": load_lines(cfg["PAYMENT_PHRASES_FILE"]),
        "brands": load_lines(cfg["BRANDS_FILE"]),
    }


def _vt_url_findings(reports) -> list[Finding]:
    findings = []
    for r in reports:
        if r.malicious > 0:
            findings.append(Finding("virustotal", "high", f"{r.malicious} engine(s) flag {r.url} as malicious"))
        elif r.suspicious > 0:
            findings.append(Finding("virustotal", "medium", f"{r.suspicious} engine(s) flag {r.url} as suspicious"))
        elif r.status == "completed":
            findings.append(Finding("virustotal", "info", f"No malicious detections for {r.url}"))
        else:
            findings.append(Finding("virustotal", "info", f"Reputation unavailable for {r.url}: {r.message}"))
    return findings


def _check_attachment_hashes(vt, attachments):
    """Look up each distinct attachment hash once, up to MAX_FILE_CHECKS. Returns {sha256: FileReport}."""
    reports = {}
    for attachment in attachments[:MAX_FILE_CHECKS]:
        if attachment.sha256 not in reports:
            reports[attachment.sha256] = vt.file_report(attachment.sha256)
    return reports


def _attachment_rows(attachments, file_reports):
    rows = []
    for a in attachments:
        level, reason = classify_attachment(a.filename)
        report = file_reports.get(a.sha256)
        rows.append({
            "filename": a.filename, "content_type": a.content_type, "size_bytes": a.size_bytes,
            "sha256": a.sha256, "risk_level": level, "risk_reason": reason,
            "vt_status": report.status if report else None,
            "vt_malicious": report.malicious if report and report.status == "completed" else None,
        })
    return rows


def _attachment_findings(attachments, file_reports) -> list[Finding]:
    findings = []
    for a in attachments:
        report = file_reports.get(a.sha256)
        if report and report.status == "completed" and report.malicious > 0:
            findings.append(Finding("attachment", "high",
                                    f"VirusTotal: {report.malicious} engine(s) flag attachment '{a.filename}' as malicious"))
    return findings


def analyze_and_store(user_id, *, sender, subject, body, received_at, source, message_id=None,
                      display_name="", auth_header=None, attachments=(), reply_to=None, return_path=None) -> dict:
    raw_sender = sender or ""
    _, parsed_name = parseaddr(raw_sender)
    display_name = display_name or parsed_name
    sender = normalize_email(sender)
    if not validate_email_address(sender):
        raise ValidationError("Sender must be a valid email address.")
    subject = (subject or "").strip()[:500]
    body = body or ""
    if len(body) > MAX_BODY_CHARS:
        raise ValidationError("Message body is too large to analyse.")
    if not subject and not body.strip():
        raise ValidationError("Provide an email subject or body to analyse.")

    res = _resources()
    known = repo.list_known_sender_emails(user_id)
    result = analyze_content(
        sender, subject, body, known, res["terms"], res["lookalike"],
        display_name=display_name, auth_header=auth_header, attachments=attachments,
        reply_to=reply_to, return_path=return_path, payment_phrases=res["phrases"], brands=res["brands"],
    )

    cfg = current_app.config
    limit = cfg["VT_MAX_URLS_PER_SCAN"]
    vt = get_vt_client()
    reports = [vt.analyze_url(url) for url in result.links[:limit]]
    file_reports = _check_attachment_hashes(vt, attachments)
    result.findings.extend(_attachment_findings(attachments, file_reports))
    attachment_rows = _attachment_rows(attachments, file_reports)

    findings = list(result.findings)
    if len(result.links) > limit:
        findings.append(Finding("virustotal", "info",
                                f"Only the first {limit} of {len(result.links)} URLs were checked"))
    findings += _vt_url_findings(reports)
    assessment = assess(result, reports)

    email_hash = generate_email_hash(sender, received_at.strftime(TS_FORMAT))
    with transaction():
        scan_id = repo.insert_scan(user_id, {
            "email_hash": email_hash,
            "sender": sender,
            "subject": subject,
            "body_excerpt": body[:BODY_EXCERPT_CHARS],
            "source": source,
            "message_id": message_id,
            "classification": assessment.classification,
            "risk_score": assessment.risk_score,
            "issue_count": assessment.issue_count,
            "received_at": received_at,
        })
        repo.insert_findings(scan_id, findings)
        for report in reports:
            repo.insert_url_analysis(user_id, scan_id, report)
        repo.insert_link_files(user_id, scan_id, sender, result.links, received_at)
        repo.insert_email_hash(user_id, scan_id, sender, email_hash, received_at)
        if attachment_rows:
            repo.insert_attachments(user_id, scan_id, attachment_rows)
        if result.matched_terms:
            repo.insert_untrusted(user_id, scan_id, sender, result.matched_terms, received_at)
        if result.spoof_method:
            repo.insert_spoofed(user_id, scan_id, sender, result.spoof_match, result.spoof_method, received_at)
        if result.is_known_sender and not result.matched_terms and assessment.classification == "safe":
            repo.upsert_trusted(user_id, sender, received_at)

    return {
        "scan_id": scan_id,
        "classification": assessment.classification,
        "risk_score": assessment.risk_score,
        "issue_count": assessment.issue_count,
    }


def get_scan_detail(user_id, scan_id):
    scan = repo.get_scan(user_id, scan_id)
    if scan is None:
        return None
    return {
        "scan": scan,
        "findings": repo.get_findings(scan_id),
        "urls": repo.list_url_analysis_for_scan(user_id, scan_id),
        "links": [r["url"] for r in repo.list_link_files(user_id, scan_id)],
        "untrusted_terms": [r["suspicious_term"] for r in repo.list_untrusted_terms(user_id, scan_id)],
        "spoofed": repo.list_spoofed(user_id, scan_id),
        "attachments": repo.list_attachments(user_id, scan_id),
        "feedback": repo.get_feedback(user_id, scan_id),
        "is_known_sender": scan["sender"] in repo.list_known_sender_emails(user_id),
    }


def record_feedback(user_id, scan_id, agrees, expected=None, note=None):
    if repo.get_scan(user_id, scan_id) is None:
        return None
    repo.upsert_feedback(user_id, scan_id, agrees, expected, note)
    return repo.get_feedback(user_id, scan_id)


def check_url(user_id, raw_url):
    try:
        url = validate_url(raw_url)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    report = get_vt_client().analyze_url(url)
    row_id = repo.insert_url_analysis(user_id, None, report)
    return repo.get_url_analysis(user_id, row_id)


def refresh_url(user_id, row_id):
    row = repo.get_url_analysis(user_id, row_id)
    if row is None:
        return None
    if row["status"] == "pending" and row["vt_analysis_id"]:
        report = get_vt_client().refresh(row["url"], row["vt_analysis_id"])
        repo.update_url_analysis(user_id, row_id, report)
        row = repo.get_url_analysis(user_id, row_id)
    return row


def dashboard_stats(user_id, days=14) -> dict:
    counts = repo.dashboard_counts(user_id)
    by_day = {r["day"]: r["n"] for r in repo.activity_timeline(user_id, days)}
    today = date.today()
    timeline = []
    for offset in range(days - 1, -1, -1):
        day = today - timedelta(days=offset)
        timeline.append({"date": day.isoformat(), "count": by_day.get(day, 0)})
    return {
        "totals": {"total": sum(counts.values()), **counts},
        "malicious_urls": repo.count_malicious_urls(user_id),
        "timeline": timeline,
        "recent": repo.recent_scans(user_id, 5),
    }
