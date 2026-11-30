"""SQLite access and first-run initialisation."""
from __future__ import annotations

import fcntl
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import current_app, g

DB_DIR = Path(__file__).resolve().parent.parent / "db"
SCHEMA_VERSION = 1


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def utc_in(minutes: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 30000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def build_reference(conn: sqlite3.Connection) -> None:
    """Create the schema and load the SQL reference data into ``conn``."""
    conn.executescript((DB_DIR / "schema.sql").read_text(encoding="utf-8"))
    conn.executescript((DB_DIR / "seed.sql").read_text(encoding="utf-8"))


def _is_initialised(path: str) -> bool:
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return False
    conn = sqlite3.connect(path, timeout=30)
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0] >= SCHEMA_VERSION
    finally:
        conn.close()


def initialise(path: str, library_dir: str, account_password: str) -> bool:
    """Create and seed the database once.  Safe to call from several processes."""
    from . import seeding

    lock_path = path + ".init-lock"
    with open(lock_path, "a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            if _is_initialised(path):
                return False
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.remove(path + suffix)
                except FileNotFoundError:
                    pass
            conn = connect(path)
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                build_reference(conn)
                with transaction(conn):
                    seeding.set_passwords(conn, account_password)
                    seeding.generate_host_checks(conn)
                    seeding.write_library(conn, library_dir, purge=True)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            finally:
                conn.close()
            return True
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def wait_until_ready(path: str, timeout: float = 120.0) -> None:
    import time

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if _is_initialised(path):
                return
        except sqlite3.Error:
            pass
        time.sleep(1)
    raise RuntimeError("database was not initialised in time")


# ---------------------------------------------------------------- Flask glue

def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def query(sql: str, args=(), one: bool = False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def execute(sql: str, args=()) -> int:
    cur = get_db().execute(sql, args)
    return cur.lastrowid


def setting(key: str, default: str = "") -> str:
    row = query("SELECT value FROM settings WHERE key = ?", (key,), one=True)
    return row["value"] if row else default


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
    initialise(app.config["DATABASE_PATH"], app.config["LIBRARY_DIR"], app.config["LAB_ACCOUNT_PASSWORD"])
