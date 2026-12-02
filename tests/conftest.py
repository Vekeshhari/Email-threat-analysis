"""Shared fixtures. Unit tests need nothing external. Integration tests use a real
MySQL test database and are skipped automatically when MySQL is unreachable."""
import pymysql
import pytest

from app import create_app
from config import TestingConfig
from scripts.init_db import apply_migrations, ensure_database

TABLES = ["schema_migrations", "verdict_feedback", "attachments", "url_analysis", "scan_results", "untrusted", "spoofed",
          "link_files", "email_hash", "trusted", "not_spoofed", "email_scans", "users"]


@pytest.fixture(scope="session")
def mysql_app():
    app = create_app("testing")
    cfg = app.config
    try:
        ensure_database(cfg)
        apply_migrations(cfg)
    except pymysql.MySQLError as exc:
        pytest.skip(f"MySQL not available for integration tests: {exc}")
    return app


@pytest.fixture
def db_client(mysql_app):
    cfg = mysql_app.config
    conn = pymysql.connect(host=cfg["MYSQL_HOST"], port=cfg["MYSQL_PORT"], user=cfg["MYSQL_USER"],
                           password=cfg["MYSQL_PASSWORD"], database=cfg["MYSQL_DATABASE"], autocommit=True)
    with conn.cursor() as cur:
        cur.execute("SET FOREIGN_KEY_CHECKS = 0")
        for table in TABLES:
            if table != "schema_migrations":
                cur.execute(f"TRUNCATE TABLE {table}")
        cur.execute("SET FOREIGN_KEY_CHECKS = 1")
    conn.close()
    return mysql_app.test_client()


@pytest.fixture
def pure_config():
    return TestingConfig
