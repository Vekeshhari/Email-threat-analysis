"""PyMySQL access layer: one connection per request, parameterised queries only."""
from contextlib import contextmanager

import pymysql
from flask import current_app, g
from pymysql.cursors import DictCursor


def get_connection():
    if "db_conn" not in g:
        cfg = current_app.config
        g.db_conn = pymysql.connect(
            host=cfg["MYSQL_HOST"],
            port=cfg["MYSQL_PORT"],
            user=cfg["MYSQL_USER"],
            password=cfg["MYSQL_PASSWORD"],
            database=cfg["MYSQL_DATABASE"],
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=False,
        )
    return g.db_conn


def close_connection(_exc=None):
    conn = g.pop("db_conn", None)
    if conn is not None:
        conn.close()


def init_app(app):
    app.teardown_appcontext(close_connection)


@contextmanager
def transaction():
    """Group several writes into one atomic unit of work."""
    conn = get_connection()
    g.in_transaction = True
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        g.in_transaction = False


def _commit_if_needed(conn):
    if not g.get("in_transaction"):
        conn.commit()


def query_one(sql, params=()):
    with get_connection().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def query_all(sql, params=()):
    with get_connection().cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchall()


def execute(sql, params=()):
    """Run a write. Returns (lastrowid, rowcount)."""
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            result = (cur.lastrowid, cur.rowcount)
        _commit_if_needed(conn)
        return result
    except Exception:
        if not g.get("in_transaction"):
            conn.rollback()
        raise


def execute_many(sql, rows):
    rows = list(rows)
    if not rows:
        return
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.executemany(sql, rows)
        _commit_if_needed(conn)
    except Exception:
        if not g.get("in_transaction"):
            conn.rollback()
        raise
