"""Data-access functions for every table. Every query is parameterised and,
where the data is private, scoped to user_id so users can only see their own rows."""
import hashlib

from app.database.db import execute, execute_many, query_all, query_one

CLASSIFICATIONS = ("safe", "suspicious", "spoofed", "malicious")
SORTABLE = {
    "created_at": "created_at",
    "risk_score": "risk_score",
    "sender": "sender",
    "subject": "subject",
    "classification": "classification",
}


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# ---------------------------------------------------------------- users
def create_user(username, email, password_hash):
    return execute(
        "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s)",
        (username, email, password_hash),
    )[0]


def get_user_by_email(email):
    return query_one("SELECT * FROM users WHERE email = %s", (email,))


def get_user_by_id(user_id):
    return query_one("SELECT id, username, email, created_at FROM users WHERE id = %s", (user_id,))


# ---------------------------------------------------------------- scans
def insert_scan(user_id, scan):
    return execute(
        """INSERT INTO email_scans (user_id, email_hash, sender, subject, body_excerpt, source,
               message_id, classification, risk_score, issue_count, received_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            user_id, scan["email_hash"], scan["sender"], scan["subject"], scan["body_excerpt"],
            scan["source"], scan.get("message_id"), scan["classification"], scan["risk_score"],
            scan["issue_count"], scan["received_at"],
        ),
    )[0]


def get_scan(user_id, scan_id):
    return query_one("SELECT * FROM email_scans WHERE id = %s AND user_id = %s", (scan_id, user_id))


def message_exists(user_id, message_id):
    row = query_one(
        "SELECT id FROM email_scans WHERE user_id = %s AND message_id = %s", (user_id, message_id)
    )
    return row is not None


def list_scans(user_id, *, search="", classification=None, sort="created_at",
               order="desc", page=1, per_page=10):
    clauses, params = ["user_id = %s"], [user_id]
    if search:
        pattern = f"%{_escape_like(search)}%"
        clauses.append("(sender LIKE %s OR subject LIKE %s)")
        params += [pattern, pattern]
    if classification:
        clauses.append("classification = %s")
        params.append(classification)
    where = " AND ".join(clauses)
    column = SORTABLE.get(sort, "created_at")  # whitelisted, never user-supplied text
    direction = "ASC" if order == "asc" else "DESC"

    total = query_one(f"SELECT COUNT(*) AS n FROM email_scans WHERE {where}", tuple(params))["n"]
    rows = query_all(
        f"""SELECT id, sender, subject, classification, risk_score, issue_count, source, created_at
            FROM email_scans WHERE {where}
            ORDER BY {column} {direction}, id DESC LIMIT %s OFFSET %s""",
        tuple(params + [per_page, (page - 1) * per_page]),
    )
    return rows, total


def delete_scan(user_id, scan_id):
    return execute("DELETE FROM email_scans WHERE id = %s AND user_id = %s", (scan_id, user_id))[1]


def dashboard_counts(user_id):
    rows = query_all(
        "SELECT classification, COUNT(*) AS n FROM email_scans WHERE user_id = %s GROUP BY classification",
        (user_id,),
    )
    counts = {c: 0 for c in CLASSIFICATIONS}
    counts.update({r["classification"]: r["n"] for r in rows})
    return counts


def activity_timeline(user_id, days):
    return query_all(
        """SELECT DATE(created_at) AS day, COUNT(*) AS n FROM email_scans
           WHERE user_id = %s AND created_at >= CURDATE() - INTERVAL %s DAY
           GROUP BY DATE(created_at)""",
        (user_id, days - 1),
    )


def recent_scans(user_id, limit=5):
    return query_all(
        """SELECT id, sender, subject, classification, risk_score, created_at FROM email_scans
           WHERE user_id = %s ORDER BY created_at DESC, id DESC LIMIT %s""",
        (user_id, limit),
    )


# ---------------------------------------------------------------- findings
def insert_findings(scan_id, findings):
    execute_many(
        "INSERT INTO scan_results (scan_id, category, severity, message) VALUES (%s, %s, %s, %s)",
        [(scan_id, f.category, f.severity, f.message[:1000]) for f in findings],
    )


def get_findings(scan_id):
    return query_all(
        "SELECT category, severity, message FROM scan_results WHERE scan_id = %s ORDER BY id", (scan_id,)
    )


# ---------------------------------------------------------------- URL analysis
def _url_values(report):
    url_hash = hashlib.sha256(report.url.encode()).hexdigest()
    return (report.url, url_hash, report.analysis_id, report.status, report.malicious,
            report.suspicious, report.harmless, report.undetected, report.reputation, report.message)


def insert_url_analysis(user_id, scan_id, report):
    return execute(
        """INSERT INTO url_analysis (user_id, scan_id, url, url_hash, vt_analysis_id, status,
               malicious, suspicious, harmless, undetected, reputation, message)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        (user_id, scan_id) + _url_values(report),
    )[0]


def update_url_analysis(user_id, row_id, report):
    _, _, analysis_id, status, mal, sus, harm, undet, rep, message = _url_values(report)
    execute(
        """UPDATE url_analysis SET vt_analysis_id = %s, status = %s, malicious = %s, suspicious = %s,
               harmless = %s, undetected = %s, reputation = %s, message = %s
           WHERE id = %s AND user_id = %s""",
        (analysis_id, status, mal, sus, harm, undet, rep, message, row_id, user_id),
    )


def get_url_analysis(user_id, row_id):
    return query_one("SELECT * FROM url_analysis WHERE id = %s AND user_id = %s", (row_id, user_id))


def list_url_analysis_for_scan(user_id, scan_id):
    return query_all(
        "SELECT * FROM url_analysis WHERE scan_id = %s AND user_id = %s ORDER BY id", (scan_id, user_id)
    )


def list_recent_url_analysis(user_id, limit=20):
    return query_all(
        """SELECT id, scan_id, url, status, malicious, suspicious, harmless, reputation, message, created_at
           FROM url_analysis WHERE user_id = %s ORDER BY created_at DESC, id DESC LIMIT %s""",
        (user_id, limit),
    )


def count_malicious_urls(user_id):
    return query_one(
        "SELECT COUNT(*) AS n FROM url_analysis WHERE user_id = %s AND malicious > 0", (user_id,)
    )["n"]


# ---------------------------------------------------------------- legacy-style detail tables
def insert_email_hash(user_id, scan_id, email_id, email_hash, received_at):
    execute(
        """INSERT IGNORE INTO email_hash (user_id, scan_id, email_id, email_hash, time_received)
           VALUES (%s, %s, %s, %s, %s)""",
        (user_id, scan_id, email_id, email_hash, received_at),
    )


def insert_link_files(user_id, scan_id, email_id, urls, received_at):
    execute_many(
        """INSERT INTO link_files (user_id, scan_id, email_id, url, time_received)
           VALUES (%s, %s, %s, %s, %s)""",
        [(user_id, scan_id, email_id, url, received_at) for url in urls],
    )


def insert_untrusted(user_id, scan_id, email_id, terms, received_at):
    execute_many(
        """INSERT INTO untrusted (user_id, scan_id, email_id, suspicious_term, time_received)
           VALUES (%s, %s, %s, %s, %s)""",
        [(user_id, scan_id, email_id, term, received_at) for term in terms],
    )


def insert_spoofed(user_id, scan_id, mail, matched_with, method, received_at):
    execute(
        """INSERT INTO spoofed (user_id, scan_id, mail, matched_with, method, time_received)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (user_id, scan_id, mail, matched_with, method, received_at),
    )


def upsert_trusted(user_id, email_id, received_at):
    execute(
        "INSERT IGNORE INTO trusted (user_id, email_id, time_received) VALUES (%s, %s, %s)",
        (user_id, email_id, received_at),
    )


def list_link_files(user_id, scan_id):
    return query_all(
        "SELECT url FROM link_files WHERE user_id = %s AND scan_id = %s ORDER BY id", (user_id, scan_id)
    )


def list_untrusted_terms(user_id, scan_id):
    return query_all(
        "SELECT suspicious_term FROM untrusted WHERE user_id = %s AND scan_id = %s ORDER BY id",
        (user_id, scan_id),
    )


def list_spoofed(user_id, scan_id):
    return query_all(
        "SELECT mail, matched_with, method FROM spoofed WHERE user_id = %s AND scan_id = %s ORDER BY id",
        (user_id, scan_id),
    )


# ---------------------------------------------------------------- trusted senders (spoof baseline)
def list_known_senders(user_id):
    return query_all(
        "SELECT email_id, time_received FROM not_spoofed WHERE user_id = %s ORDER BY email_id", (user_id,)
    )


def list_known_sender_emails(user_id):
    return [r["email_id"] for r in query_all(
        "SELECT email_id FROM not_spoofed WHERE user_id = %s", (user_id,)
    )]


def add_known_sender(user_id, email):
    execute(
        "INSERT IGNORE INTO not_spoofed (user_id, email_id, time_received) VALUES (%s, %s, NOW())",
        (user_id, email),
    )


def remove_known_sender(user_id, email):
    execute("DELETE FROM not_spoofed WHERE user_id = %s AND email_id = %s", (user_id, email))


# ---------------------------------------------------------------- attachments
def insert_attachments(user_id, scan_id, attachments):
    execute_many(
        """INSERT INTO attachments (user_id, scan_id, filename, content_type, size_bytes, sha256,
               risk_level, risk_reason, vt_status, vt_malicious)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
        [(user_id, scan_id, a["filename"][:255], a["content_type"][:127], a["size_bytes"], a["sha256"],
          a["risk_level"], a["risk_reason"][:255], a.get("vt_status"), a.get("vt_malicious"))
         for a in attachments],
    )


def list_attachments(user_id, scan_id):
    return query_all(
        """SELECT filename, content_type, size_bytes, sha256, risk_level, risk_reason,
               vt_status, vt_malicious FROM attachments WHERE user_id = %s AND scan_id = %s ORDER BY id""",
        (user_id, scan_id),
    )


# ---------------------------------------------------------------- analyst feedback
def upsert_feedback(user_id, scan_id, agrees, expected, note):
    execute(
        """INSERT INTO verdict_feedback (user_id, scan_id, agrees, expected_classification, note)
           VALUES (%s, %s, %s, %s, %s)
           ON DUPLICATE KEY UPDATE agrees = VALUES(agrees),
               expected_classification = VALUES(expected_classification), note = VALUES(note)""",
        (user_id, scan_id, 1 if agrees else 0, expected, note),
    )


def get_feedback(user_id, scan_id):
    return query_one(
        "SELECT agrees, expected_classification, note, updated_at FROM verdict_feedback "
        "WHERE user_id = %s AND scan_id = %s",
        (user_id, scan_id),
    )
