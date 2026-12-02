"""Copy rows from the legacy desktop database into the web platform, assigned to one user.

Read-only on the legacy database and insert-ignore on the target, so nothing is deleted
and re-running is safe. Usage:
    python scripts/import_legacy.py --user-id 1 --legacy-database email_spoof1
"""
import argparse
import re
import sys
from pathlib import Path

import pymysql
from pymysql.cursors import DictCursor

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# legacy table -> (legacy columns, target table, target columns after user_id)
MAPPINGS = [
    ("trusted", ["email_id", "time_received"], "trusted", ["email_id", "time_received"]),
    ("not_spoofed", ["email_id", "time_received"], "not_spoofed", ["email_id", "time_received"]),
    ("email_hash", ["email_id", "email_hash", "time_received"], "email_hash",
     ["email_id", "email_hash", "time_received"]),
    ("untrusted", ["email_id", "suspicious_term", "time_received"], "untrusted",
     ["email_id", "suspicious_term", "time_received"]),
    ("link_files", ["email_id", "url", "time_received"], "link_files", ["email_id", "url", "time_received"]),
    ("spoofed", ["mail", "time_received"], "spoofed", ["mail", "time_received"]),
]
_IDENTIFIER = re.compile(r"^[A-Za-z0-9_]+$")


def main():
    from config import Config
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--user-id", type=int, required=True, help="Owner for imported rows")
    parser.add_argument("--legacy-database", default="email_spoof1")
    args = parser.parse_args()
    if not _IDENTIFIER.match(args.legacy_database):
        raise SystemExit("Invalid legacy database name.")

    def connect(database):
        return pymysql.connect(host=Config.MYSQL_HOST, port=Config.MYSQL_PORT, user=Config.MYSQL_USER,
                               password=Config.MYSQL_PASSWORD, database=database, charset="utf8mb4",
                               cursorclass=DictCursor, autocommit=True)

    source = connect(args.legacy_database)
    target = connect(Config.MYSQL_DATABASE)
    try:
        with source.cursor() as src, target.cursor() as dst:
            for legacy_table, legacy_cols, target_table, target_cols in MAPPINGS:
                src.execute("SELECT COUNT(*) AS n FROM information_schema.tables "
                            "WHERE table_schema = %s AND table_name = %s",
                            (args.legacy_database, legacy_table))
                if src.fetchone()["n"] == 0:
                    print(f"  skip  {legacy_table}: not present in legacy database")
                    continue
                src.execute(f"SELECT {', '.join(legacy_cols)} FROM `{legacy_table}`")
                rows = src.fetchall()
                # Null-safe equality (<=>) lets us detect rows already imported, even in
                # tables without a unique key, so re-running the import never duplicates data.
                match_sql = (f"SELECT 1 FROM `{target_table}` WHERE user_id <=> %s AND "
                             + " AND ".join(f"`{c}` <=> %s" for c in target_cols) + " LIMIT 1")
                insert_sql = (f"INSERT INTO `{target_table}` (user_id, {', '.join(target_cols)}) "
                              f"VALUES ({', '.join(['%s'] * (len(target_cols) + 1))})")
                inserted = skipped = 0
                for row in rows:
                    values = (args.user_id, *[row[c] for c in legacy_cols])
                    dst.execute(match_sql, values)
                    if dst.fetchone():
                        skipped += 1
                        continue
                    dst.execute(insert_sql, values)
                    inserted += 1
                print(f"  {legacy_table} -> {target_table}: {inserted} imported, {skipped} already present")
    finally:
        source.close()
        target.close()


if __name__ == "__main__":
    main()
