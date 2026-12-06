# 🛡️ ThreatLens

### Email Threat Analysis & Phishing Detection Platform

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask&logoColor=white](https://img.shields.io/badge/Flask-000000?style=for-the-badge\&logo=flask\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/MySQL-4479A1?style=for-the-badge&logo=mysql&logoColor=white](https://img.shields.io/badge/MySQL-4479A1?style=for-the-badge\&logo=mysql\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Bootstrap-7952B3?style=for-the-badge&logo=bootstrap&logoColor=white](https://img.shields.io/badge/Bootstrap-7952B3?style=for-the-badge\&logo=bootstrap\&logoColor=white)" />   \<img src="[https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge\&logo=docker\&logoColor=white)" /> \</p>

\<p align="center">   \<b>Detect. Investigate. Protect.\</b>\<br>   A Full-Stack Email Threat Analysis & Phishing Detection Platform \</p>

\<p align="center">   \<img src="[https://img.shields.io/badge/Security-First-success?style=flat-square](https://img.shields.io/badge/Security-First-success?style=flat-square)" />   \<img src="[https://img.shields.io/badge/REST-API-orange?style=flat-square](https://img.shields.io/badge/REST-API-orange?style=flat-square)" />   \<img src="[https://img.shields.io/badge/Tests-120%20Passed-brightgreen?style=flat-square](https://img.shields.io/badge/Tests-120%20Passed-brightgreen?style=flat-square)" />   \<img src="[https://img.shields.io/badge/Status-Active%20Development-blue?style=flat-square](https://img.shields.io/badge/Status-Active%20Development-blue?style=flat-square)" /> \</p>

---

## 📌 Overview

**ThreatLens** is a full-stack cybersecurity web application designed to identify phishing emails, sender spoofing, lookalike characters, suspicious keywords, deceptive links, and malicious URLs.

Originally developed as a Python Tkinter desktop application, the project was redesigned using Flask and MySQL into a web-based platform featuring individual user accounts, REST APIs, interactive dashboards, scan history, and downloadable PDF investigation reports.

It combines automated email analysis, threat intelligence integration, and security-focused application development to support email threat investigations.

## ✨ Key Features

| Feature                   | Description                                              |
| ------------------------- | -------------------------------------------------------- |
| 📧 Email Analysis         | Upload `.eml` files or manually enter email details      |
| 🎭 Spoof Detection        | Levenshtein distance and lookalike-character analysis    |
| 🔗 URL Analysis           | Extract suspicious links and detect deceptive hyperlinks |
| 🌐 VirusTotal Integration | Check URL reputation and threat intelligence             |
| 🧬 Email Authentication   | Analyse SPF, DKIM and DMARC results                      |
| 📎 Attachment Analysis    | Identify risky extensions and calculate SHA-256 hashes   |
| 📊 Risk Assessment        | Generate threat classifications and risk scores          |
| 📈 Dashboard              | View scan statistics and activity timelines              |
| 📜 Scan History           | Search, filter, sort and manage investigations           |
| 📄 PDF Reports            | Generate downloadable investigation reports              |
| 👤 Authentication         | Secure registration, login and session management        |
| 📬 MailHog Integration    | Import and analyse emails from a local test inbox        |
| 🧑‍💻 Analyst Feedback    | Record verdict feedback for future detection tuning      |
| ⭐ Trusted Senders         | Maintain user-specific trusted sender baselines          |

## 🔍 Threat Detection Engine

ThreatLens uses multiple analysis techniques to identify suspicious email characteristics.

### 1. Sender Spoofing Detection

- Levenshtein distance-based sender similarity.
- Lookalike-character and homoglyph detection.
- Comparison against user-defined trusted senders.
- Display-name impersonation analysis.

### 2. Email Content Analysis

- Suspicious keyword identification.
- Payment-change fraud indicators.
- Impersonation-related language detection.
- Subject and body content analysis.

### 3. URL & Link Analysis

- URL extraction from email content.
- Display-text versus actual hyperlink comparison.
- URL shortener detection.
- Suspicious URL structure analysis.
- VirusTotal URL reputation checks.

### 4. Email Authentication

- SPF authentication results.
- DKIM authentication results.
- DMARC authentication results.
- Reply-To and Return-Path mismatch analysis.

### 5. Attachment Analysis

- Suspicious file extension identification.
- Double-extension detection.
- Macro-enabled document identification.
- SHA-256 attachment hashing.
- VirusTotal hash reputation lookup.

**Note:** Attachments are never opened or executed. Only their hashes are used for reputation checks.

## ⚙️ Risk Assessment

The detection engine combines multiple indicators to generate:

- **Classification:** Safe, suspicious, spoofed or malicious.
- **Risk Score:** Numerical risk assessment from 0–100.
- **Findings:** Detailed suspicious indicators.
- **Investigation Report:** Analysis results and reputation information.

## 🏗️ System Architecture

ThreatLens follows a modular architecture that separates application routes, business logic, database operations, and frontend presentation.

```text
                    USER
                      |
                      ▼
             Flask Web Application
                      |
          ┌───────────┴───────────┐
          ▼                       ▼
    Authentication             Dashboard
          |                       |
          └───────────┬───────────┘
                      ▼
               Email Analysis
                      |
          ┌───────────┴───────────┐
          ▼                       ▼
    Detection Engine          URL Analyzer
          |                       |
          ▼                       ▼
    Threat Scoring           VirusTotal API
          |                       |
          └───────────┬───────────┘
                      ▼
                MySQL Database
                      |
          ┌───────────┴───────────┐
          ▼                       ▼
      Scan History            PDF Reports
```

### Application Architecture

| Layer        | Responsibility                                  |
| ------------ | ----------------------------------------------- |
| Routes       | HTTP requests and application endpoints         |
| Services     | Email analysis, URL analysis and threat scoring |
| Database     | MySQL connections and transactions              |
| Repositories | Centralized, user-scoped SQL operations         |
| Templates    | Jinja2 and Bootstrap frontend                   |
| Static       | CSS and JavaScript functionality                |

## 🛠️ Technology Stack

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=flat-square\&logo=python\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask](https://img.shields.io/badge/Flask-000000?style=flat-square\&logo=flask)" />
&#x20; \<img src="[https://img.shields.io/badge/MySQL-4479A1?style=flat-square&logo=mysql&logoColor=white](https://img.shields.io/badge/MySQL-4479A1?style=flat-square\&logo=mysql\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white](https://img.shields.io/badge/HTML5-E34F26?style=flat-square\&logo=html5\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white](https://img.shields.io/badge/CSS3-1572B6?style=flat-square\&logo=css3\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/Bootstrap-7952B3?style=flat-square&logo=bootstrap&logoColor=white](https://img.shields.io/badge/Bootstrap-7952B3?style=flat-square\&logo=bootstrap\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-2496ED?style=flat-square\&logo=docker\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/Pytest-0A9EDC?style=flat-square&logo=pytest&logoColor=white](https://img.shields.io/badge/Pytest-0A9EDC?style=flat-square\&logo=pytest\&logoColor=white)" />
&#x20; \<img src="[https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square&logo=githubactions&logoColor=white](https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square\&logo=githubactions\&logoColor=white)" />
\</p>

| Category     | Technologies                               |
| ------------ | ------------------------------------------ |
| Backend      | Python, Flask, PyMySQL                     |
| Frontend     | HTML, CSS, Bootstrap 5, JavaScript, Jinja2 |
| Database     | MySQL                                      |
| Security     | Werkzeug, Flask-WTF, CSRF Protection       |
| Integrations | VirusTotal API, MailHog                    |
| Testing      | Pytest, MySQL Integration Tests            |
| Deployment   | Docker, Docker Compose, Gunicorn           |
| CI/CD        | GitHub Actions                             |

## 📂 Project Structure

```text
Email-threat-analysis/
│
├── app/
│   ├── database/
│   │   ├── db.py
│   │   └── repositories.py
│   │
│   ├── routes/
│   │   ├── auth.py
│   │   ├── dashboard.py
│   │   ├── email.py
│   │   ├── url.py
│   │   ├── history.py
│   │   ├── mailhog.py
│   │   └── api.py
│   │
│   ├── services/
│   │   ├── email_analyzer.py
│   │   ├── threat_scoring.py
│   │   ├── url_analyzer.py
│   │   ├── eml_parser.py
│   │   ├── mailhog_service.py
│   │   ├── scan_service.py
│   │   └── report_pdf.py
│   │
│   ├── templates/
│   ├── static/
│   └── utils/
│
├── data/
├── docker/
├── legacy/
├── migrations/
├── scripts/
├── tests/
│
├── .github/workflows/
├── config.py
├── run.py
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── Makefile
```

## 🔌 REST API

The application provides REST endpoints for email analysis, URL reputation checks, and investigation management.

| Method | Endpoint                   | Purpose                      |
| ------ | -------------------------- | ---------------------------- |
| POST   | `/api/email/analyze`       | Analyse an email             |
| GET    | `/api/scans`               | Retrieve scan history        |
| GET    | `/api/scans/<id>`          | View scan details            |
| DELETE | `/api/scans/<id>`          | Delete a scan                |
| POST   | `/api/url/analyze`         | Analyse URL reputation       |
| POST   | `/api/url/<id>/refresh`    | Refresh pending URL analysis |
| GET    | `/api/urls`                | Retrieve URL history         |
| GET    | `/api/dashboard/stats`     | Dashboard statistics         |
| POST   | `/api/mailhog/sync`        | Synchronize test emails      |
| POST   | `/api/scans/<id>/feedback` | Submit analyst feedback      |

## 🔐 Security Implementation

Security is integrated throughout the application.

- Password hashing using Werkzeug.
- CSRF protection for forms and API write operations.
- Secure session management using HttpOnly and SameSite cookies.
- User-specific database access controls.
- Parameterized SQL queries to prevent SQL injection.
- Input validation and upload restrictions.
- XSS protection through template autoescaping and safe DOM manipulation.
- Environment-based secret and API key management.
- Security response headers and open-redirect protection.

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- MySQL 8 or MariaDB 10.6+
- Git
- VirusTotal API key (optional)

### 1. Clone the Repository

```bash
git clone https://github.com/Vekeshhari/Email-threat-analysis.git
cd Email-threat-analysis
```

### 2. Create a Virtual Environment

```bash
python -m venv venv
```

Activate it:

```bash
# Windows
venv\Scripts\activate

# Linux / macOS
source venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements-dev.txt
```

### 4. Configure Environment

```bash
cp .env.example .env
```

Configure the database credentials, Flask secret key and optional VirusTotal API key in `.env`.

### 5. Initialize Database

```bash
python scripts/init_db.py
```

### 6. Run the Application

```bash
python run.py
```

Open the application:

`http://127.0.0.1:5000`

## 🐳 Docker Deployment

Docker Compose provides an alternative setup with MySQL, MailHog and the application.

```bash
cp .env.example .env
```

Configure the required environment variables and run:

```bash
make up
```

| Service       | URL                                            |
| ------------- | ---------------------------------------------- |
| ThreatLens    | [http://localhost:8080](http://localhost:8080) |
| MailHog Inbox | [http://localhost:8025](http://localhost:8025) |

Stop the containers:

```bash
make down
```

## 🧪 Testing & CI/CD

ThreatLens includes automated unit tests and MySQL integration tests.

Run the test suite:

```bash
pytest
```

The GitHub Actions workflow performs:

- Code quality checks.
- Automated test execution.
- MySQL integration testing.
- Dependency vulnerability auditing.
- Docker image build verification.

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Automated%20Tests-120%20Passed-brightgreen?style=for-the-badge&logo=pytest](https://img.shields.io/badge/Automated%20Tests-120%20Passed-brightgreen?style=for-the-badge\&logo=pytest)" />
\</p>

## ⚠️ Known Limitations

- VirusTotal free-tier API quotas can delay reputation results.
- Sender spoof detection currently relies on trusted sender baselines and local-part similarity; full lookalike-domain comparison is not implemented.
- Attachment hashes are checked for reputation, but attachment files are never uploaded.
- Password reset and email verification are not implemented.
- Production load testing is pending.
- Application-level brute-force protection is not yet implemented.

## 🎯 Learning Outcomes

This project demonstrates practical experience in:

- Full-stack web application development.
- Python programming and modular architecture.
- Email security and phishing detection.
- REST API development and database integration.
- Secure authentication and authorization.
- Third-party API integration.
- Automated testing and Docker-based deployment.
- CI/CD workflows and application security.

## 👨‍💻 Author

**Vekesh Hari**

GitHub: [@Vekeshhari](https://github.com/Vekeshhari)

Project: [ThreatLens – Email Threat Analysis](https://github.com/Vekeshhari/Email-threat-analysis)

---

\<p align="center">
&#x20; \<b>🛡️ ThreatLens — Making Email Threat Investigation Smarter.\</b>
\</p>
