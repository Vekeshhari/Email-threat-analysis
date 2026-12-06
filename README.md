# 🛡️ ThreatLens

### Email Threat Analysis & Phishing Detection Platform

\<p align="center">   \<img src="[https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge\&logo=python\&logoColor=white)"/>   \<img src="[https://img.shields.io/badge/Flask-Web%20Framework-black?style=for-the-badge&logo=flask](https://img.shields.io/badge/Flask-Web%20Framework-black?style=for-the-badge\&logo=flask)"/>   \<img src="[https://img.shields.io/badge/MySQL-Database-4479A1?style=for-the-badge&logo=mysql&logoColor=white](https://img.shields.io/badge/MySQL-Database-4479A1?style=for-the-badge\&logo=mysql\&logoColor=white)"/>   \<img src="[https://img.shields.io/badge/Bootstrap-5-7952B3?style=for-the-badge&logo=bootstrap&logoColor=white](https://img.shields.io/badge/Bootstrap-5-7952B3?style=for-the-badge\&logo=bootstrap\&logoColor=white)"/>   \<img src="[https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-Ready-2496ED?style=for-the-badge\&logo=docker\&logoColor=white)"/> \</p>

\<p align="center">   \<b>Detect. Investigate. Protect.\</b>\<br/>   A full-stack cybersecurity platform for identifying phishing emails, sender spoofing, suspicious links, and malicious email indicators. \</p>

\<p align="center">   \<img src="[https://img.shields.io/badge/Security-First-success?style=flat-square](https://img.shields.io/badge/Security-First-success?style=flat-square)"/>   \<img src="[https://img.shields.io/badge/REST-API-orange?style=flat-square](https://img.shields.io/badge/REST-API-orange?style=flat-square)"/>   \<img src="[https://img.shields.io/badge/Tests-120%20Passed-brightgreen?style=flat-square](https://img.shields.io/badge/Tests-120%20Passed-brightgreen?style=flat-square)"/>   \<img src="[https://img.shields.io/badge/Status-Active%20Development-blue?style=flat-square](https://img.shields.io/badge/Status-Active%20Development-blue?style=flat-square)"/> \</p>

---

## 📌 Overview

**ThreatLens** is a full-stack email threat analysis and phishing detection platform designed to identify suspicious email activity through automated security analysis.

The application analyses email content, sender information, authentication headers, suspicious attachments, and embedded URLs to identify potential phishing, spoofing, impersonation, and malicious indicators.

Originally developed as a Python Tkinter desktop application, ThreatLens was redesigned as a Flask and MySQL web platform with user authentication, REST APIs, interactive dashboards, investigation history, and downloadable PDF reports.

## ✨ Key Features

| Feature                   | Description                                                                                        |
| ------------------------- | -------------------------------------------------------------------------------------------------- |
| 📧 Email Analysis         | Upload `.eml` files or manually enter email details for analysis                                   |
| 🎭 Spoof Detection        | Detect suspicious sender impersonation using Levenshtein distance and lookalike-character analysis |
| 🔗 URL Analysis           | Identify suspicious links, deceptive URLs, redirects and URL shorteners                            |
| 🌐 VirusTotal Integration | Check URL reputation using VirusTotal API                                                          |
| 🧬 Email Authentication   | Analyse SPF, DKIM and DMARC authentication results                                                 |
| 📎 Attachment Analysis    | Identify risky attachment extensions and calculate SHA-256 hashes                                  |
| 📊 Risk Scoring           | Generate threat classifications and risk scores from 0–100                                         |
| 📈 Dashboard              | View scan statistics, threat distribution and recent activity                                      |
| 📜 Scan History           | Search, filter, sort and manage previous investigations                                            |
| 📄 PDF Reports            | Generate downloadable security investigation reports                                               |
| 👤 User Authentication    | Individual accounts, secure sessions and user-specific data                                        |
| 📬 MailHog Integration    | Import and analyse emails from a local testing inbox                                               |
| 🧑‍💻 Analyst Feedback    | Record analyst feedback to support future detection tuning                                         |

## 🔍 Threat Detection Engine

ThreatLens combines multiple detection techniques to identify suspicious email characteristics.

### 1. Sender Spoofing Detection

- Levenshtein distance-based sender similarity.
- Lookalike-character and homoglyph comparison.
- Trusted sender baseline comparison.
- Display-name impersonation indicators.

### 2. Email Content Analysis

- Suspicious keyword detection.
- Payment-change fraud indicators.
- Role-based impersonation patterns.
- Suspicious subject and body content.

### 3. URL & Link Analysis

- URL extraction from email content.
- Display-text versus actual hyperlink comparison.
- URL shortener identification.
- Suspicious URL structure analysis.
- VirusTotal URL reputation checks.

### 4. Email Authentication Analysis

- SPF authentication results.
- DKIM authentication results.
- DMARC authentication results.
- Reply-To and Return-Path mismatches.

### 5. Attachment Analysis

- Suspicious file extension identification.
- Double-extension detection.
- Macro-enabled document identification.
- SHA-256 attachment hashing.

**Note:** Attachments are treated as data, never opened or executed. Domain-level lookalike comparison and attachment reputation lookup should be verified against the current implementation before being advertised as completed capabilities.

## ⚙️ Risk Assessment

The platform combines detected indicators to produce:

- **Classification:** Threat verdict such as safe, suspicious, spoofed or malicious.
- **Risk Score:** Numerical risk assessment from 0–100.
- **Findings:** Identified suspicious characteristics.
- **Investigation Report:** Detailed analysis with evidence and reputation results.

## 🏗️ System Architecture

ThreatLens follows a modular application architecture separating HTTP routes, business logic, database operations and frontend presentation.

```text
                  USER
                    |
                    ▼
           Flask Web Application
                    |
          ┌─────────┴─────────┐
          ▼                   ▼
     Authentication       Dashboard
          |                   |
          └─────────┬─────────┘
                    ▼
             Email Analysis
                    |
          ┌─────────┴──────────┐
          ▼                    ▼
     Detection Engine      URL Analyzer
          |                    |
          ▼                    ▼
     Risk Scoring          VirusTotal API
          |                    |
          └─────────┬──────────┘
                    ▼
              MySQL Database
                    |
          ┌─────────┴─────────┐
          ▼                   ▼
      Scan History        PDF Reports
```

### Backend Architecture

| Layer        | Responsibility                                  |
| ------------ | ----------------------------------------------- |
| Routes       | HTTP requests and application endpoints         |
| Services     | Email analysis, URL analysis and threat scoring |
| Database     | MySQL queries and transactional persistence     |
| Repositories | Centralized, user-scoped SQL operations         |
| Templates    | Jinja2 and Bootstrap frontend                   |
| Static       | CSS and JavaScript functionality                |

## 🛠️ Technology Stack

\<p>
\<img src="[https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white](https://img.shields.io/badge/Python-3776AB?style=flat-square\&logo=python\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/Flask-000000?style=flat-square&logo=flask](https://img.shields.io/badge/Flask-000000?style=flat-square\&logo=flask)"/>
\<img src="[https://img.shields.io/badge/MySQL-4479A1?style=flat-square&logo=mysql&logoColor=white](https://img.shields.io/badge/MySQL-4479A1?style=flat-square\&logo=mysql\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/HTML5-E34F26?style=flat-square&logo=html5&logoColor=white](https://img.shields.io/badge/HTML5-E34F26?style=flat-square\&logo=html5\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/CSS3-1572B6?style=flat-square&logo=css3&logoColor=white](https://img.shields.io/badge/CSS3-1572B6?style=flat-square\&logo=css3\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/Bootstrap-7952B3?style=flat-square&logo=bootstrap&logoColor=white](https://img.shields.io/badge/Bootstrap-7952B3?style=flat-square\&logo=bootstrap\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white](https://img.shields.io/badge/Docker-2496ED?style=flat-square\&logo=docker\&logoColor=white)"/>
\<img src="[https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square&logo=githubactions&logoColor=white](https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square\&logo=githubactions\&logoColor=white)"/>
\</p>

**Backend:** Python, Flask, PyMySQL, REST APIs

**Frontend:** HTML, CSS, Bootstrap 5, JavaScript, Jinja2

**Database:** MySQL

**Security:** Werkzeug, Flask-WTF, CSRF Protection, Parameterized SQL

**Integrations:** VirusTotal API, MailHog

**Testing:** Pytest, MySQL Integration Tests

**Deployment:** Docker, Docker Compose, Gunicorn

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
├── config.py
├── run.py
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── requirements-dev.txt
└── Makefile
```

## 🔌 REST API

The application provides REST endpoints for email analysis, URL reputation checks and investigation management.

| Method | Endpoint                   | Purpose                 |
| ------ | -------------------------- | ----------------------- |
| POST   | `/api/email/analyze`       | Analyse an email        |
| GET    | `/api/scans`               | Retrieve scan history   |
| GET    | `/api/scans/<id>`          | View scan details       |
| DELETE | `/api/scans/<id>`          | Delete a scan           |
| POST   | `/api/url/analyze`         | Analyse URL reputation  |
| GET    | `/api/urls`                | Retrieve URL history    |
| GET    | `/api/dashboard/stats`     | Dashboard statistics    |
| POST   | `/api/mailhog/sync`        | Synchronize test emails |
| POST   | `/api/scans/<id>/feedback` | Submit analyst feedback |

## 🔐 Security Implementation

Security is integrated throughout the application.

- Password hashing using Werkzeug.
- CSRF protection for forms and API write operations.
- Session security using HttpOnly and SameSite cookies.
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

### 2. Create Virtual Environment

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

Configure your database credentials, Flask secret key and optional VirusTotal API key in `.env`.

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

Docker Compose provides an alternative setup for running the application with MySQL and MailHog.

```bash
cp .env.example .env
```

Configure the required environment variables and run:

```bash
make up
```

Application: `http://localhost:8080`

MailHog: `http://localhost:8025`

To stop the containers:

```bash
make down
```

## 🧪 Testing & Continuous Integration

ThreatLens includes unit and MySQL integration tests.

```bash
pytest
```

The GitHub Actions workflow performs:

- Code quality checks.
- Automated test execution.
- MySQL integration testing.
- Dependency vulnerability auditing.
- Docker image build verification.

**Recorded test result:** 120 tests passed.

## ⚠️ Current Limitations

- VirusTotal free-tier API rate limits may delay reputation results.
- Domain-level lookalike comparison requires further implementation.
- Attachment malware reputation coverage requires further verification.
- Password reset and email verification are not implemented.
- Production load testing is pending.
- Additional brute-force protection is recommended for deployment.

## 🎯 Project Objectives

This project demonstrates practical implementation of:

- Full-stack web application development.
- Email security and phishing detection.
- Python programming and modular application design.
- REST API development and database integration.
- Secure authentication and authorization.
- Third-party API integration.
- Automated testing and Docker-based deployment.

## 👨‍💻 Author

**Vekesh Hari**

GitHub: [@Vekeshhari](https://github.com/Vekeshhari)

Project: [ThreatLens – Email Threat Analysis](https://github.com/Vekeshhari/Email-threat-analysis)

---

\<p align="center">
&#x20; \<b>🛡️ ThreatLens — Making Email Threat Investigation Smarter.\</b>
\</p>
