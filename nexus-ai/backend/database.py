"""Shared SQLite connection, WAL concurrency settings, and non-destructive migrations.

One database location independent of launch folder and import order.
Preserves existing audit_runs, packages, events, users, and sessions records.
"""
from __future__ import annotations

import os
import pathlib
import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Iterator

_INIT_LOCK = threading.Lock()
_INITIALIZED_PATHS: set[str] = set()

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_runs (
    run_id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    service TEXT NOT NULL,
    layer TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence REAL NOT NULL,
    anomaly_ratio REAL NOT NULL,
    sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY,
    body TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY,
    sid TEXT,
    body TEXT,
    prev TEXT,
    hash TEXT
);

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    owner TEXT,
    created_at REAL NOT NULL,
    service TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    diagnosis_json TEXT,
    events_json TEXT,
    ai_summary_json TEXT
);

CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('admin', 'approver', 'reviewer', 'user')),
    salt BLOB NOT NULL,
    pw BLOB NOT NULL,
    algo TEXT NOT NULL DEFAULT 'scrypt',
    created_at REAL NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    expires REAL NOT NULL,
    created_at REAL NOT NULL DEFAULT 0,
    csrf TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL,
    ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS eval_datasets (
    dataset_id TEXT PRIMARY KEY,
    owner TEXT,
    dataset_name TEXT NOT NULL,
    version TEXT,
    created_at REAL NOT NULL,
    level_count INTEGER NOT NULL,
    case_count INTEGER NOT NULL,
    level_summary_json TEXT NOT NULL,
    rubric_json TEXT,
    parse_warnings_json TEXT
);

CREATE TABLE IF NOT EXISTS eval_cases (
    dataset_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    level_num INTEGER NOT NULL,
    level_name TEXT,
    difficulty TEXT,
    system TEXT,
    title TEXT,
    public_case_json TEXT NOT NULL,
    eval_key_json TEXT,
    PRIMARY KEY (dataset_id, case_id),
    FOREIGN KEY (dataset_id) REFERENCES eval_datasets(dataset_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS eval_runs (
    run_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    owner TEXT,
    created_at REAL NOT NULL,
    status TEXT NOT NULL,
    diagnostic_source TEXT,
    duration_ms REAL,
    result_json TEXT NOT NULL,
    evaluation_json TEXT,
    sha256 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_sid ON events(sid);
CREATE INDEX IF NOT EXISTS idx_investigations_owner ON investigations(owner);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
CREATE INDEX IF NOT EXISTS idx_login_attempts_key_ts ON login_attempts(key, ts);
CREATE INDEX IF NOT EXISTS idx_eval_runs_ds_case ON eval_runs(dataset_id, case_id);
"""


def db_path() -> str:
    return os.environ.get("NEXUS_DB") or str(pathlib.Path(__file__).with_name("nexus_audit.db"))


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _migrate_users_table(conn: sqlite3.Connection) -> None:
    """Safely upgrade legacy users table CHECK constraint and add missing columns."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
    ).fetchone()
    if not row or not row[0]:
        return
    sql_text = row[0]
    cols = _table_columns(conn, "users")
    needs_role_rebuild = "'admin'" not in sql_text or "'user'" not in sql_text

    if needs_role_rebuild:
        conn.execute(
            """
            CREATE TABLE users_new (
                name TEXT PRIMARY KEY,
                role TEXT NOT NULL CHECK(role IN ('admin', 'approver', 'reviewer', 'user')),
                salt BLOB NOT NULL,
                pw BLOB NOT NULL,
                algo TEXT NOT NULL DEFAULT 'scrypt',
                created_at REAL NOT NULL DEFAULT 0,
                disabled INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        algo_expr = "algo" if "algo" in cols else "'scrypt'"
        created_expr = "created_at" if "created_at" in cols else str(time.time())
        disabled_expr = "disabled" if "disabled" in cols else "0"
        conn.execute(
            f"""
            INSERT INTO users_new (name, role, salt, pw, algo, created_at, disabled)
            SELECT name, role, salt, pw, {algo_expr}, {created_expr}, {disabled_expr} FROM users
            """
        )
        conn.execute("DROP TABLE users")
        conn.execute("ALTER TABLE users_new RENAME TO users")
    else:
        if "algo" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN algo TEXT NOT NULL DEFAULT 'scrypt'")
        if "created_at" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN created_at REAL NOT NULL DEFAULT 0")
        if "disabled" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")


def _migrate_other_tables(conn: sqlite3.Connection) -> None:
    # Sessions: add created_at, csrf if missing
    s_cols = _table_columns(conn, "sessions")
    if s_cols:
        if "created_at" not in s_cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN created_at REAL NOT NULL DEFAULT 0")
        if "csrf" not in s_cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN csrf TEXT")

    # Packages: add owner if missing (nullable for legacy records)
    p_cols = _table_columns(conn, "packages")
    if p_cols and "owner" not in p_cols:
        conn.execute("ALTER TABLE packages ADD COLUMN owner TEXT")

    # Audit runs: add owner if missing (nullable for legacy records)
    a_cols = _table_columns(conn, "audit_runs")
    if a_cols and "owner" not in a_cols:
        conn.execute("ALTER TABLE audit_runs ADD COLUMN owner TEXT")

    # Investigations: add ai_summary_json if missing (never overwrites original diagnosis_json)
    i_cols = _table_columns(conn, "investigations")
    if i_cols and "ai_summary_json" not in i_cols:
        conn.execute("ALTER TABLE investigations ADD COLUMN ai_summary_json TEXT")

    # Append-only triggers on events table
    for op in ("UPDATE", "DELETE"):
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS no_{op} BEFORE {op} ON events "
            f"BEGIN SELECT RAISE(ABORT, 'append-only'); END"
        )


def _apply_pragmas(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
    except sqlite3.OperationalError:
        # Some filesystems may not support WAL; keep default rollback journal.
        pass


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL)
    _migrate_users_table(conn)
    _migrate_other_tables(conn)


def connect() -> sqlite3.Connection:
    """Open a configured SQLite connection and guarantee schema & migrations."""
    path = db_path()
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(path, timeout=15, check_same_thread=False)
    _apply_pragmas(conn)
    # Re-run initialization if path is new or file was cleared/replaced (e.g., tests).
    with _INIT_LOCK:
        need_init = path not in _INITIALIZED_PATHS
        if not need_init:
            try:
                conn.execute("SELECT 1 FROM packages LIMIT 0")
                conn.execute("SELECT 1 FROM users LIMIT 0")
                conn.execute("SELECT 1 FROM investigations LIMIT 0")
            except sqlite3.OperationalError:
                need_init = True
        if need_init:
            init_schema(conn)
            conn.commit()
            _INITIALIZED_PATHS.add(path)
    return conn


@contextmanager
def session() -> Iterator[sqlite3.Connection]:
    """Context manager that always commits/rolls back and closes the connection."""
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def reset_init_cache() -> None:
    with _INIT_LOCK:
        _INITIALIZED_PATHS.clear()
