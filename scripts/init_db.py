"""Create the database and apply pending SQL migrations.

Idempotent: applied versions are recorded in schema_migrations and skipped next time.
Usage:  python scripts/init_db.py
"""
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path

import pymysql

ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS_DIR = ROOT / "migrations"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_IDENTIFIER = re.compile(r"^[A-Za-z0-9_]+$")


def _safe_identifier(name: str) -> str:
    if not _IDENTIFIER.match(name):
        raise ValueError(f"Unsafe database name: {name!r}")
    return name


def _connect(cfg: Mapping, database=None):
    return pymysql.connect(
        host=cfg["MYSQL_HOST"], port=int(cfg["MYSQL_PORT"]), user=cfg["MYSQL_USER"],
        password=cfg["MYSQL_PASSWORD"], database=database, charset="utf8mb4", autocommit=True,
    )


def ensure_database(cfg: Mapping) -> None:
    name = _safe_identifier(cfg["MYSQL_DATABASE"])
    conn = _connect(cfg)
    try:
        with conn.cursor() as cur:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{name}` "
                        "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
    finally:
        conn.close()


def split_sql(script: str) -> list[str]:
    statements = []
    for chunk in script.split(";"):
        lines = [line for line in chunk.splitlines() if line.strip() and not line.strip().startswith("--")]
        statement = "\n".join(lines).strip()
        if statement:
            statements.append(statement)
    return statements


def apply_migrations(cfg: Mapping) -> list[str]:
    conn = _connect(cfg, cfg["MYSQL_DATABASE"])
    applied_now = []
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS schema_migrations ("
                        "version VARCHAR(100) PRIMARY KEY, applied_at DATETIME DEFAULT CURRENT_TIMESTAMP)")
            cur.execute("SELECT version FROM schema_migrations")
            done = {row[0] for row in cur.fetchall()}
            for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
                if path.stem in done:
                    continue
                for statement in split_sql(path.read_text(encoding="utf-8")):
                    cur.execute(statement)
                cur.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.stem,))
                applied_now.append(path.stem)
    finally:
        conn.close()
    return applied_now


def main() -> None:
    from config import config_by_name
    cls = config_by_name[os.getenv("FLASK_CONFIG", "development")]
    cfg = {k: getattr(cls, k) for k in ("MYSQL_HOST", "MYSQL_PORT", "MYSQL_USER",
                                         "MYSQL_PASSWORD", "MYSQL_DATABASE")}
    ensure_database(cfg)
    applied = apply_migrations(cfg)
    print(f"Database '{cfg['MYSQL_DATABASE']}' ready. Applied: {applied or 'nothing new'}")


if __name__ == "__main__":
    main()
