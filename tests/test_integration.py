"""End-to-end tests against a real MySQL test database. Verifies auth, authorisation
(users only see their own data), the analysis pipeline and the REST API."""
import io


PASSWORD = "StrongPass123"


def _register_and_login(client, username, email):
    client.post("/register", data={"username": username, "email": email,
                                   "password": PASSWORD, "confirm_password": PASSWORD})
    return client.post("/login", data={"email": email, "password": PASSWORD})


def test_protected_page_redirects_anonymous_users(db_client):
    response = db_client.get("/dashboard")
    assert response.status_code == 302 and "/login" in response.headers["Location"]


def test_protected_api_returns_401_json(db_client):
    response = db_client.get("/api/scans")
    assert response.status_code == 401
    assert response.get_json()["error"] == "Authentication required."


def test_registration_stores_hashed_password_not_plaintext(db_client, mysql_app):
    _register_and_login(db_client, "alice_t", "alice@example.com")
    from app.database import db as dbmod
    with mysql_app.app_context():
        row = dbmod.query_one("SELECT password_hash FROM users WHERE email = %s", ("alice@example.com",))
        dbmod.close_connection()
    assert row["password_hash"] != PASSWORD and row["password_hash"].startswith(("scrypt", "pbkdf2"))


def test_wrong_password_is_rejected_with_generic_message(db_client):
    _register_and_login(db_client, "bob_t", "bob@example.com")
    db_client.post("/logout")
    response = db_client.post("/login", data={"email": "bob@example.com", "password": "wrong"},
                              follow_redirects=True)
    assert b"Invalid email or password." in response.data


def test_manual_analysis_is_stored_and_visible_to_owner(db_client):
    _register_and_login(db_client, "carol_t", "carol@example.com")
    response = db_client.post("/api/email/analyze", json={
        "sender": "billing@vendor.com",
        "subject": "Urgent: invoice payment",
        "body": "Please verify your account immediately.",
    })
    assert response.status_code == 201
    body = response.get_json()
    assert body["classification"] in {"suspicious", "safe"}
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert detail["scan"]["sender"] == "billing@vendor.com"
    assert "invoice" in detail["untrusted_terms"]


def test_users_cannot_access_each_others_scans(db_client):
    _register_and_login(db_client, "dave_t", "dave@example.com")
    scan_id = db_client.post("/api/email/analyze", json={
        "sender": "x@y.com", "subject": "Private", "body": "secret"}).get_json()["scan_id"]
    db_client.post("/logout")

    _register_and_login(db_client, "erin_t", "erin@example.com")
    assert db_client.get(f"/api/scans/{scan_id}").status_code == 404
    assert db_client.get(f"/history/{scan_id}").status_code == 404
    assert db_client.get(f"/history/{scan_id}/pdf").status_code == 404
    assert db_client.delete(f"/api/scans/{scan_id}").status_code == 404
    assert db_client.get("/api/scans").get_json()["total"] == 0


def test_scan_history_supports_search_filter_and_pagination(db_client):
    _register_and_login(db_client, "frank_t", "frank@example.com")
    for i in range(3):
        db_client.post("/api/email/analyze", json={"sender": f"user{i}@test.com",
                                                   "subject": f"Report {i}", "body": "hello"})
    db_client.post("/api/email/analyze", json={"sender": "bank@phish.com",
                                               "subject": "Urgent payment", "body": "verify identity"})
    data = db_client.get("/api/scans?q=phish").get_json()
    assert data["total"] == 1 and data["items"][0]["sender"] == "bank@phish.com"

    page = db_client.get("/api/scans?per_page=2&page=2").get_json()
    assert page["total"] == 4 and page["pages"] == 2 and len(page["items"]) == 2


def test_invalid_query_parameters_are_rejected(db_client):
    _register_and_login(db_client, "gina_t", "gina@example.com")
    assert db_client.get("/api/scans?sort=password;DROP").status_code == 400
    assert db_client.get("/api/scans?classification=bogus").status_code == 400


def test_sql_injection_attempt_in_search_is_inert(db_client):
    _register_and_login(db_client, "hank_t", "hank@example.com")
    db_client.post("/api/email/analyze", json={"sender": "a@b.com", "subject": "hi", "body": "x"})
    response = db_client.get("/api/scans?q=' OR '1'='1")
    assert response.status_code == 200 and response.get_json()["total"] == 0


def test_eml_upload_is_analysed(db_client):
    _register_and_login(db_client, "ivan_t", "ivan@example.com")
    eml = (b"From: Fake CEO <ceo@company.com>\r\nSubject: Urgent payment\r\n"
           b"Date: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nPlease verify your bank details.\r\n")
    response = db_client.post("/api/email/analyze",
                              data={"eml_file": (io.BytesIO(eml), "suspect.eml")},
                              content_type="multipart/form-data")
    assert response.status_code == 201
    assert response.get_json()["classification"] in {"suspicious", "safe"}


def test_non_eml_upload_is_rejected(db_client):
    _register_and_login(db_client, "jane_t", "jane@example.com")
    response = db_client.post("/api/email/analyze",
                              data={"eml_file": (io.BytesIO(b"MZ"), "payload.exe")},
                              content_type="multipart/form-data")
    assert response.status_code == 400 and "Only .eml" in response.get_json()["error"]


def test_url_check_without_key_is_unconfigured_not_an_error(db_client):
    _register_and_login(db_client, "kai_t", "kai@example.com")
    response = db_client.post("/api/url/analyze", json={"url": "https://example.com"})
    assert response.status_code == 201
    assert response.get_json()["status"] == "unconfigured"


def test_invalid_url_is_rejected_before_any_lookup(db_client):
    _register_and_login(db_client, "lea_t", "lea@example.com")
    response = db_client.post("/api/url/analyze", json={"url": "javascript:alert(1)"})
    assert response.status_code == 400


def test_known_sender_management_and_spoof_baseline(db_client):
    _register_and_login(db_client, "mia_t", "mia@example.com")
    db_client.post("/email/senders/add", data={"email": "ceo@company.com"})
    response = db_client.post("/api/email/analyze", json={
        "sender": "ce0@company.com", "subject": "Quarterly report", "body": "see attached"})
    scan_id = response.get_json()["scan_id"]
    detail = db_client.get(f"/api/scans/{scan_id}").get_json()
    assert detail["spoofed"][0]["matched_with"] == "ceo@company.com"
    assert detail["scan"]["classification"] == "spoofed"


def test_dashboard_stats_come_from_database(db_client):
    _register_and_login(db_client, "nina_t", "nina@example.com")
    assert db_client.get("/api/dashboard/stats").get_json()["totals"]["total"] == 0
    db_client.post("/api/email/analyze", json={"sender": "a@b.com", "subject": "hi", "body": "hello"})
    stats = db_client.get("/api/dashboard/stats").get_json()
    assert stats["totals"]["total"] == 1 and stats["totals"]["safe"] == 1
    assert len(stats["timeline"]) == 14


def test_pdf_report_is_generated_for_owner(db_client):
    _register_and_login(db_client, "omar_t", "omar@example.com")
    scan_id = db_client.post("/api/email/analyze", json={
        "sender": "a@b.com", "subject": "<script>x</script>", "body": "hello"}).get_json()["scan_id"]
    response = db_client.get(f"/history/{scan_id}/pdf")
    assert response.status_code == 200
    assert response.mimetype == "application/pdf" and response.data.startswith(b"%PDF")


def test_security_headers_are_present(db_client):
    response = db_client.get("/login")
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_open_redirect_via_next_parameter_is_blocked(db_client):
    _register_and_login(db_client, "pat_t", "pat@example.com")
    db_client.post("/logout")
    response = db_client.post("/login?next=https://evil.example/steal",
                              data={"email": "pat@example.com", "password": PASSWORD})
    assert response.status_code == 302 and response.headers["Location"].endswith("/dashboard")


def test_malicious_url_from_virustotal_makes_scan_malicious(db_client, mysql_app):
    """Full pipeline with a mocked VirusTotal session: the URL result must reach the stored
    scan, its url_analysis rows and its classification."""
    from unittest.mock import MagicMock, patch
    from app.services.url_analyzer import VirusTotalClient

    def fake_response(status=200, payload=None):
        r = MagicMock(); r.status_code = status; r.json.return_value = payload or {}; return r

    session = MagicMock()
    session.post.return_value = fake_response(200, {"data": {"id": "an-1"}})
    session.get.return_value = fake_response(200, {"data": {"attributes": {
        "status": "completed", "stats": {"malicious": 5, "suspicious": 0, "harmless": 50, "undetected": 3}}}})
    client = VirusTotalClient(api_key="mock-key", session=session, sleep=lambda _s: None)

    _register_and_login(db_client, "quinn_t", "quinn@example.com")
    with patch("app.services.scan_service.get_vt_client", return_value=client):
        response = db_client.post("/api/email/analyze", json={
            "sender": "news@example.org", "subject": "Your parcel",
            "body": '<a href="https://evil.example/track">https://parcel.example/track</a>'})
    body = response.get_json()
    assert body["classification"] == "malicious"
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert detail["urls"][0]["malicious"] == 5 and detail["urls"][0]["reputation"] == "malicious"
    assert any(f["category"] == "virustotal" and f["severity"] == "high" for f in detail["findings"])


def test_pending_virustotal_result_can_be_refreshed(db_client):
    from unittest.mock import MagicMock, patch
    from app.services.url_analyzer import VirusTotalClient

    def fake_response(status=200, payload=None):
        r = MagicMock(); r.status_code = status; r.json.return_value = payload or {}; return r

    queued = MagicMock()
    queued.post.return_value = fake_response(200, {"data": {"id": "pend-9"}})
    queued.get.return_value = fake_response(200, {"data": {"attributes": {"status": "queued"}}})
    _register_and_login(db_client, "rita_t", "rita@example.com")
    with patch("app.services.scan_service.get_vt_client",
               return_value=VirusTotalClient("k", session=queued, sleep=lambda _s: None, poll_attempts=1)):
        row = db_client.post("/api/url/analyze", json={"url": "https://slow.example"}).get_json()
    assert row["status"] == "pending"

    finished = MagicMock()
    finished.get.return_value = fake_response(200, {"data": {"attributes": {
        "status": "completed", "stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}}})
    with patch("app.services.scan_service.get_vt_client",
               return_value=VirusTotalClient("k", session=finished, sleep=lambda _s: None)):
        refreshed = db_client.post(f"/api/url/{row['id']}/refresh").get_json()
    assert refreshed["status"] == "completed" and refreshed["reputation"] == "harmless"


def test_dangerous_attachment_upload_is_stored_and_classified(db_client):
    _register_and_login(db_client, "uma_t", "uma@example.com")
    eml = (b"From: Billing <billing@vendor.com>\r\nSubject: Invoice\r\n"
           b"Date: Mon, 01 Jun 2026 10:00:00 +0000\r\nMIME-Version: 1.0\r\n"
           b'Content-Type: multipart/mixed; boundary="XX"\r\n\r\n'
           b"--XX\r\nContent-Type: text/plain\r\n\r\nSee attached.\r\n"
           b'--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="invoice.pdf.exe"\r\n'
           b"Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--XX--\r\n")
    response = db_client.post("/api/email/analyze",
                              data={"eml_file": (io.BytesIO(eml), "invoice.eml")},
                              content_type="multipart/form-data")
    assert response.status_code == 201
    body = response.get_json()
    assert body["classification"] == "malicious"
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert detail["attachments"][0]["filename"] == "invoice.pdf.exe"
    assert detail["attachments"][0]["risk_level"] == "high"
    assert len(detail["attachments"][0]["sha256"]) == 64


def test_authentication_header_from_upload_is_used(db_client):
    _register_and_login(db_client, "vic_t", "vic@example.com")
    eml = (b"From: news@example.org\r\nSubject: Lunch\r\nAuthentication-Results: mx; dmarc=fail\r\n"
           b"Date: Mon, 01 Jun 2026 10:00:00 +0000\r\n\r\nSee you at noon.\r\n")
    body = db_client.post("/api/email/analyze", data={"eml_file": (io.BytesIO(eml), "a.eml")},
                          content_type="multipart/form-data").get_json()
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert any(f["category"] == "authentication" and f["severity"] == "high" for f in detail["findings"])


def test_domain_spoof_is_detected_end_to_end(db_client):
    _register_and_login(db_client, "wes_t", "wes@example.com")
    db_client.post("/email/senders/add", data={"email": "hr@company.com"})
    body = db_client.post("/api/email/analyze", json={
        "sender": "payroll@company-support.com", "subject": "Salary", "body": "Review"}).get_json()
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert detail["spoofed"][0]["method"] == "domain_lookalike"
    assert detail["scan"]["classification"] == "spoofed"


def test_feedback_is_saved_and_updated(db_client):
    _register_and_login(db_client, "xena_t", "xena@example.com")
    scan_id = db_client.post("/api/email/analyze", json={
        "sender": "a@b.com", "subject": "hi", "body": "hello"}).get_json()["scan_id"]
    first = db_client.post(f"/api/scans/{scan_id}/feedback", json={"agrees": False,
                                                                  "expected_classification": "suspicious"})
    assert first.status_code == 200 and first.get_json()["agrees"] == 0
    second = db_client.post(f"/api/scans/{scan_id}/feedback", json={"agrees": True})
    assert second.get_json()["agrees"] == 1
    detail = db_client.get(f"/api/scans/{scan_id}").get_json()
    assert detail["feedback"]["agrees"] == 1


def test_feedback_validation_and_ownership(db_client):
    _register_and_login(db_client, "yara_t", "yara@example.com")
    scan_id = db_client.post("/api/email/analyze", json={
        "sender": "a@b.com", "subject": "hi", "body": "hello"}).get_json()["scan_id"]
    assert db_client.post(f"/api/scans/{scan_id}/feedback", json={"agrees": "yes"}).status_code == 400
    assert db_client.post(f"/api/scans/{scan_id}/feedback",
                          json={"agrees": True, "expected_classification": "bogus"}).status_code == 400
    db_client.post("/logout")
    _register_and_login(db_client, "zack_t", "zack@example.com")
    assert db_client.post(f"/api/scans/{scan_id}/feedback", json={"agrees": True}).status_code == 404


def test_attachment_hash_known_malicious_to_virustotal_makes_scan_malicious(db_client):
    """An innocent-looking filename whose hash VirusTotal flags must still be classified malicious."""
    from unittest.mock import MagicMock, patch
    from app.services.url_analyzer import VirusTotalClient

    def response(status=200, payload=None):
        r = MagicMock(); r.status_code = status; r.json.return_value = payload or {}; return r

    session = MagicMock()
    session.get.return_value = response(200, {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 12, "suspicious": 0, "harmless": 0}}}})
    client = VirusTotalClient(api_key="mock-key", session=session, sleep=lambda _s: None)

    _register_and_login(db_client, "ada_t", "ada@example.com")
    eml = (b"From: Docs <docs@partner.org>\r\nSubject: Agenda\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n"
           b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="Q"\r\n\r\n'
           b"--Q\r\nContent-Type: text/plain\r\n\r\nSee the agenda.\r\n"
           b'--Q\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="agenda.pdf"\r\n'
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--Q--\r\n")
    with patch("app.services.scan_service.get_vt_client", return_value=client):
        body = db_client.post("/api/email/analyze", data={"eml_file": (io.BytesIO(eml), "a.eml")},
                              content_type="multipart/form-data").get_json()
    assert body["classification"] == "malicious"
    detail = db_client.get(f"/api/scans/{body['scan_id']}").get_json()
    assert detail["attachments"][0]["vt_status"] == "completed"
    assert detail["attachments"][0]["vt_malicious"] == 12


def test_unknown_attachment_hash_is_not_treated_as_malicious(db_client):
    from unittest.mock import MagicMock, patch
    from app.services.url_analyzer import VirusTotalClient

    session = MagicMock()
    session.get.return_value = MagicMock(status_code=404)
    client = VirusTotalClient(api_key="mock-key", session=session, sleep=lambda _s: None)

    _register_and_login(db_client, "bo_t", "bo@example.com")
    eml = (b"From: Docs <docs@partner.org>\r\nSubject: Agenda\r\nDate: Mon, 01 Jun 2026 10:00:00 +0000\r\n"
           b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="Z"\r\n\r\n'
           b"--Z\r\nContent-Type: text/plain\r\n\r\nSee the agenda.\r\n"
           b'--Z\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="agenda.pdf"\r\n'
           b"Content-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--Z--\r\n")
    with patch("app.services.scan_service.get_vt_client", return_value=client):
        body = db_client.post("/api/email/analyze", data={"eml_file": (io.BytesIO(eml), "a.eml")},
                              content_type="multipart/form-data").get_json()
    assert body["classification"] == "safe"
    assert db_client.get(f"/api/scans/{body['scan_id']}").get_json()["attachments"][0]["vt_status"] == "not_found"
