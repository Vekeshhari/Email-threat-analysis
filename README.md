# ThreatLens — Email Threat Analysis & Phishing Detection Platform

[![CI](https://github.com/Vekeshhari/Email-threat-analysis/actions/workflows/ci.yml/badge.svg)](https://github.com/Vekeshhari/Email-threat-analysis/actions/workflows/ci.yml)

A full-stack cybersecurity web application that analyses emails for phishing, sender spoofing,
lookalike domains and characters, suspicious keywords, deceptive links and malicious URLs.
It began as a Tkinter desktop tool (preserved unchanged in `legacy/`) and was rebuilt as a
Flask + MySQL web platform with per-user accounts, a REST API, a dashboard and PDF reports.

---

## Features

| Area | What it does |
|---|---|
| **Authentication** | Registration, login, logout, Werkzeug password hashing, session management, CSRF protection, open-redirect protection, generic login errors |
| **Dashboard** | Totals, distribution chart, 14-day activity timeline, recent scans. Every figure is an SQL aggregate over the user's own rows |
| **Email analysis** | Upload `.eml` files or paste message details. Keyword scan, lookalike and Levenshtein spoof checks, link extraction, display-vs-href mismatch, URL shortener detection, VirusTotal link reputation |
| **URL check** | Standalone reputation lookup with pending-state refresh, rate-limit, timeout and key-error handling |
| **Scan history** | Search, classification filter, sortable columns, pagination, delete |
| **Investigation reports** | Verdict, risk score, findings, keywords, spoof matches, URL reputation, and a **PDF export** |
| **Trusted senders** | Per-user spoof baseline. Mark a sender trusted from any report |
| **MailHog integration** | Reads the local MailHog test inbox, analyses new messages, and skips message IDs already processed |
| **Legacy migration** | Imports rows from the original `email_spoof1` database without deleting anything |

## Detection engine (preserved from the desktop app)

The algorithms moved from `mail_analyzer.py` into `app/services/email_analyzer.py` as pure functions:

- **Levenshtein spoof detection**, threshold `max(1, 25% of username length)`
- **Lookalike-character comparison** using `lookalike_map.json`, with the original 0.80 / 0.90 similarity thresholds
- **Suspicious keyword detection** using `suspicious_terms.txt`
- **Link extraction** and **display-vs-href mismatch** detection
- **URL shortener detection**
- **SHA-256 email hashing** of sender and timestamp

Deliberate improvements over the original are listed below. Each one is covered by a test:

1. Every matching keyword is reported. The original stopped at the first hit.
2. Keywords use word boundaries, so `info` no longer matches `information`.
3. Shortener detection matches the hostname, not a substring.
4. Trailing punctuation is stripped from extracted URLs.
5. Domain mismatch is also checked, for example text reading `https://bank.com` linking to `evil.example`.
6. The spoof baseline is an explicit per-user trusted list. The original added the first sender it saw to the trusted list automatically, so an attacker's address could become the reference. When no baseline exists, the spoof check is skipped and the report says so.
7. MailHog timestamps come from the message's `Created` field, not from the time of processing, so the hash is stable.

## Detection coverage

| Signal | Source | Severity | Verdict effect |
|---|---|---|---|
| Look-alike sender **domain** (`company-support.com`, `company.co`, `c0mpany.com`) | sender address vs trusted domains | high | spoofed |
| **Display-name** impersonation (`CEO <attacker@evil.ru>`) | `From` header | high | spoofed |
| Role claim from an unverified address (`CEO John` from gmail) | `From` header | medium | suspicious |
| **SPF / DKIM / DMARC** failures | `Authentication-Results` header | high / medium | risk score |
| Executable attachment (`.exe`, `.scr`, `.js`, `.ps1`, …) | attachment name | high | malicious |
| **Double extension** (`invoice.pdf.exe`) | attachment name | high | malicious |
| Macro-enabled Office (`.docm`, `.xlsm`) | attachment name | medium | suspicious |
| Attachment hash checked on VirusTotal | attachment SHA-256 (hash only) | high | malicious verdict |
| Reply-To mismatch (replies routed outside sender domain) | headers | medium | risk score |
| Return-Path mismatch | headers | low | informational |
| Payment-change fraud language (`change of bank details`, `new IBAN`…) | subject and body | high | suspicious |
| Homoglyphs: Latin mixed with Cyrillic or Greek in sender, link, display name or subject | text | high | suspicious |
| Punycode (`xn--`) internationalised domains | sender and link hosts | high | suspicious |
| URL structure: raw IP host, `@` credential trick, brand name in an unrelated domain, excessive subdomains | links | high / medium | suspicious |
| Attachment hash (SHA-256) stored for every attachment | attachment content | info | audit trail |
| Sender local-part look-alike and Levenshtein (original) | sender address | high | spoofed |
| Keywords, link mismatch, URL shorteners, VirusTotal (original) | body and links | medium–high | suspicious / malicious |

Attachments are hashed and risk-rated by name. Up to 5 distinct hashes per message are looked up on VirusTotal (hash only, the file is never uploaded). They are never opened or executed.

Spoof checks against the trusted list need an explicit baseline. Add the exact domains and addresses
you use (for example `hr@company.com`) to **Trusted Senders**. Without a baseline, look-alike checks are skipped and the report says so.

## Analyst feedback

Every investigation report asks **"Is this verdict right?"**. Analysts can confirm the verdict or
choose the expected classification. Feedback is stored per scan in `verdict_feedback`, and the
accumulated feedback is the data for tuning detection weights over time.

## Architecture

```
email-threat-platform/
├── run.py                      # entry point
├── config.py                   # env-driven configuration (dev / prod / testing)
├── app/
│   ├── __init__.py             # application factory, error handlers, security headers
│   ├── extensions.py           # CSRFProtect
│   ├── database/
│   │   ├── db.py               # PyMySQL connection per request, transactions, parameterised helpers
│   │   └── repositories.py     # every SQL statement, user-scoped
│   ├── routes/                 # Flask blueprints
│   │   ├── auth.py  dashboard.py  email.py  url.py  history.py  mailhog.py
│   │   └── api.py              # JSON REST API
│   ├── services/
│   │   ├── email_analyzer.py   # pure detection engine (no I/O)
│   │   ├── threat_scoring.py   # verdict + 0–100 risk score
│   │   ├── url_analyzer.py     # VirusTotal v3 client
│   │   ├── eml_parser.py       # inert .eml parsing
│   │   ├── mailhog_service.py  # MailHog API integration
│   │   ├── scan_service.py     # orchestration + transactional persistence
│   │   └── report_pdf.py       # ReportLab investigation report
│   ├── utils/                  # auth decorator, validators, JSON serialisation
│   ├── templates/              # Jinja2 (Bootstrap 5 dark theme)
│   └── static/                 # CSS + vanilla JS modules (no build step)
├── migrations/001_web_platform.sql   # core schema
├── migrations/002_detection_and_feedback.sql  # attachments, feedback, new spoof methods
├── migrations/003_advanced_detection.sql      # VirusTotal file-hash results
├── Dockerfile  docker-compose.yml  docker/entrypoint.sh  .dockerignore   # containers
├── Makefile                          # common tasks (make help)
├── .github/workflows/ci.yml          # lint, tests with MySQL, dependency audit, image build
├── scripts/
│   ├── init_db.py              # creates DB, applies migrations (idempotent)
│   ├── import_legacy.py        # copies legacy rows into the new schema (idempotent)
│   └── send_test_emails.py     # sends demo emails into MailHog
├── data/                       # suspicious_terms.txt, lookalike_map.json
├── tests/                      # 120 tests: unit + MySQL integration
├── legacy/                     # original desktop application, unchanged
├── requirements.txt  requirements-dev.txt  pytest.ini  .env.example  .gitignore
```

**Layering.** Routes handle HTTP only. Services hold business logic. The pure detection
engine has no I/O and is unit-tested on plain strings. `repositories.py` is the only place
SQL appears, and every private query takes `user_id`.

**Frontend ↔ backend.** Pages are server-rendered Jinja2 templates. Interactive features call
the JSON API with `fetch`, sending the CSRF token in the `X-CSRFToken` header. JavaScript builds
the DOM with `textContent`, never `innerHTML`, so email content cannot inject markup.

## Database

Run `python scripts/init_db.py`. It creates the database and applies `migrations/*.sql` in order,
recording each one in `schema_migrations`. Running it again changes nothing.

Tables: `users`, `email_scans`, `scan_results`, `url_analysis`, plus the legacy-named tables
`trusted`, `untrusted`, `not_spoofed` (the trusted-sender list), `spoofed`, `link_files`, and
`email_hash`. Each legacy table gains a `user_id` owner. Keys and indexes include:

- Foreign keys with `ON DELETE CASCADE` from users to all owned rows, and from scans to their findings and URL checks
- `UNIQUE(user_id, message_id)` on scans, which prevents duplicate MailHog processing
- `UNIQUE(user_id, email_hash)` on hashes and `UNIQUE(user_id, email_id)` on trusted senders
- Indexes on `(user_id, created_at)`, `(user_id, classification)` and `scan_id`

The migration uses `CREATE TABLE IF NOT EXISTS` only. Nothing is dropped or deleted.

## REST API

All endpoints require a session. Unauthenticated calls get `401` JSON. Mutating calls require the
`X-CSRFToken` header.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/email/analyze` | Analyse an `.eml` upload (`multipart`, field `eml_file`) or JSON `{sender, subject, body}` → `201 {scan_id, classification, risk_score, issue_count}` |
| GET | `/api/scans` | List. Query: `q`, `classification`, `sort`, `order`, `page`, `per_page` (max 50) |
| GET | `/api/scans/<id>` | Full scan detail: findings, URL results, keywords, spoof matches |
| DELETE | `/api/scans/<id>` | Delete a scan and its dependent rows |
| POST | `/api/url/analyze` | Check a URL → `201` with reputation |
| POST | `/api/url/<id>/refresh` | Re-query a pending VirusTotal analysis |
| GET | `/api/urls` | Recent URL checks |
| GET | `/api/dashboard/stats` | Dashboard aggregates |
| POST | `/api/mailhog/sync` | Pull and analyse new MailHog messages |
| POST | `/api/scans/<id>/feedback` | Record `{agrees: bool, expected_classification?, note?}` on a verdict |

Error responses are `{"error": "..."}` with an appropriate status: `400` validation, `401`
unauthenticated, `404` not found or not owned, `413` upload too large, `502` MailHog unreachable.

Page routes: `/register`, `/login`, `/logout`, `/dashboard`, `/email/analyze`, `/email/senders`,
`/urls/`, `/history/`, `/history/<id>`, `/history/<id>/pdf`, `/history/<id>/trust`, `/mailhog/`.

## Security

- **Secrets** come only from environment variables. Nothing is committed. The VirusTotal key never reaches the browser.
- **Passwords** are hashed with Werkzeug (scrypt by default). Login uses a dummy hash for unknown emails so response timing does not reveal which accounts exist.
- **CSRF** is enforced on every form and API write (Flask-WTF).
- **Sessions**: `HttpOnly`, `SameSite=Lax`, optional `Secure`, 8-hour lifetime, rotated on login.
- **Authorisation**: every private query filters by the session's `user_id`. Other users' IDs return `404`, and the test suite verifies this on every endpoint.
- **SQL injection**: all values are bound parameters. Sort columns and the classification filter are checked against allow-lists. The search input is LIKE-escaped.
- **XSS**: Jinja autoescapes templates. JavaScript never uses `innerHTML` with server or email data.
- **Uploads**: only `.eml` is accepted, with a 5 MB limit enforced by Flask before the body is read. Files are parsed as data. Attachments are ignored and nothing is executed or rendered. HTML bodies are never shown raw.
- **Untrusted input**: email bodies and URLs are treated as data. Only the URL string is sent externally.
- **Headers**: CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Cache-Control: no-store` on API responses.
- **Logging** records failed logins without the submitted password or address.

### What is sent to VirusTotal

For each URL in an analysed message, and for each URL checked directly, the **full URL string**
is sent to `virustotal.com`. Nothing else is: not the email body, sender, subject or recipient.
Only the first `VT_MAX_URLS_PER_SCAN` URLs of a message are checked. Users should not submit
URLs containing private tokens unless they accept that disclosure. Analysis is skipped entirely
when no API key is set.

## Full-stack deployment

### Docker Compose (recommended)

```bash
cp .env.example .env     # set SECRET_KEY, MYSQL_ROOT_PASSWORD, MYSQL_PASSWORD, VIRUSTOTAL_API_KEY
make up                  # builds the image, starts MySQL, MailHog and the app
```

- App: http://localhost:8080
- MailHog inbox: http://localhost:8025 (send test mail with `make mail-demo` after starting)
- Migrations run automatically on container start, and are safe to repeat.
- Stop with `make down`. Data persists in the `db-data` volume.

Compose sets `SESSION_COOKIE_SECURE=false` for plain HTTP. Set it to `true` behind HTTPS.

### Makefile shortcuts

```bash
make help            # list targets
make install test    # install dependencies, run the suite
make run             # development server
make db-init         # create database and apply migrations
make import-legacy USER_ID=1 LEGACY_DB=email_spoof1
```

### Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request:
1. **test**: pyflakes, then the full suite with coverage against a MySQL 8.4 service container.
2. **audit**: `pip-audit` checks `requirements.txt` for known vulnerabilities.
3. **docker**: builds the production image, once tests pass.

## Local setup

Requirements: Python 3.10+ (3.12 tested), MySQL 8 or MariaDB 10.6+.

```bash
python -m venv venv
source venv/bin/activate              # Windows: venv\Scripts\activate
pip install -r requirements-dev.txt

cp .env.example .env                  # then edit: SECRET_KEY, MYSQL_*, VIRUSTOTAL_API_KEY
```

Create a MySQL user with rights to the target database. Do not use root in production:

```sql
CREATE USER 'threat_app'@'localhost' IDENTIFIED BY 'a-strong-password';
GRANT ALL PRIVILEGES ON email_threat_platform.* TO 'threat_app'@'localhost';
```

Generate a secret key with `python -c "import secrets; print(secrets.token_hex(32))"`.

```bash
python scripts/init_db.py             # create database and apply migrations
python run.py                         # http://127.0.0.1:5000
```

Optional, to populate the MailHog test inbox (with MailHog running on ports 1025 and 8025):

```bash
python scripts/send_test_emails.py
```

### Importing legacy desktop data

Register a web account first so it has an ID, then run:

```bash
python scripts/import_legacy.py --user-id 1 --legacy-database email_spoof1
```

It reads the legacy database, copies rows into your account, and skips anything already imported,
so it is safe to run again. The legacy database itself is never modified.

## Running tests

```bash
pytest
```

- **Unit tests** (no database, no network, no API key): detection engine, scoring, VirusTotal
  client with mocked HTTP, `.eml` parsing, MailHog normalisation, validators.
- **Integration tests** need MySQL. Set `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_HOST`, and optionally
  `TEST_MYSQL_DATABASE` (default `email_threat_platform_test`). They are skipped automatically
  if MySQL is unreachable. They cover auth, cross-user isolation, the analysis pipeline (with a mocked
  VirusTotal), pagination, injection attempts, uploads and PDF generation.

Last run: **120 passed** (`pytest`).

## Deployment

```bash
export FLASK_CONFIG=production
export SESSION_COOKIE_SECURE=true
gunicorn -w 4 -b 0.0.0.0:8000 "run:app"
```

- Put Gunicorn behind a TLS-terminating reverse proxy such as nginx or Caddy. Production enables
  `Secure` cookies, so the site must be served over HTTPS.
- Set `MAX_UPLOAD_MB` and `VIRUSTOTAL_TIMEOUT` to values that suit your traffic.
- Run `scripts/init_db.py` as part of each deployment. It is safe to repeat.
- For multi-instance deployments, add a shared rate limiter in front of login and the API.
  Brute-force protection is not implemented inside the app.

## Known limitations

- VirusTotal's free tier has strict per-minute quotas. Results may show as `rate_limited` or `pending`, and the UI says so.
- Spoof detection compares **sender local parts** against your trusted list. It does not yet compare look-alike **domains** (for example `c0mpany.com`). That is the natural next detector.
- Attachment content is hashed but not checked against a malware service. Add VirusTotal's file endpoint to scan attachment hashes.
- There is no password reset or email verification.
- The app is not yet covered by a load test.
