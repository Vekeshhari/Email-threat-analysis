"""Application configuration. Every secret is read from environment variables."""
import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def _env_bool(name, default=False):
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    APP_NAME = "ThreatLens"
    SECRET_KEY = os.getenv("SECRET_KEY", "")
    TESTING = False
    DEBUG = False
    WTF_CSRF_ENABLED = True
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

    # MySQL (credentials come from the environment, never from source code)
    MYSQL_HOST = os.getenv("MYSQL_HOST", "localhost")
    MYSQL_PORT = int(os.getenv("MYSQL_PORT", "3306"))
    MYSQL_USER = os.getenv("MYSQL_USER", "root")
    MYSQL_PASSWORD = os.getenv("MYSQL_PASSWORD", "")
    MYSQL_DATABASE = os.getenv("MYSQL_DATABASE", "email_threat_platform")

    # External services
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
    VIRUSTOTAL_TIMEOUT = float(os.getenv("VIRUSTOTAL_TIMEOUT", "10"))
    VT_POLL_ATTEMPTS = int(os.getenv("VT_POLL_ATTEMPTS", "2"))
    VT_POLL_DELAY = float(os.getenv("VT_POLL_DELAY", "1.5"))
    VT_MAX_URLS_PER_SCAN = int(os.getenv("VT_MAX_URLS_PER_SCAN", "4"))
    MAILHOG_API_URL = os.getenv("MAILHOG_API_URL", "http://localhost:8025/api/v2/messages")

    # Uploads: MAX_CONTENT_LENGTH is enforced by Flask before the body is read
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "5"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    ALLOWED_UPLOAD_EXTENSIONS = frozenset({"eml"})

    # Detection resources (shared with the legacy desktop app)
    DATA_DIR = BASE_DIR / "data"
    SUSPICIOUS_TERMS_FILE = str(DATA_DIR / "suspicious_terms.txt")
    LOOKALIKE_MAP_FILE = str(DATA_DIR / "lookalike_map.json")
    PAYMENT_PHRASES_FILE = str(DATA_DIR / "payment_fraud_phrases.txt")
    BRANDS_FILE = str(DATA_DIR / "brands.txt")

    # Session and cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    SESSION_COOKIE_SECURE = True


class TestingConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = False
    SECRET_KEY = "test-only-secret-key"
    MYSQL_DATABASE = os.getenv("TEST_MYSQL_DATABASE", "email_threat_platform_test")
    VIRUSTOTAL_API_KEY = ""  # tests never need a real key or network access
    SESSION_COOKIE_SECURE = False


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
