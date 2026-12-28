"""SQLite storage for AppGlance.

One connection per thread; every write goes through a single lock so the
monitor workers and the web server never fight over the database file.
"""
import json
import os
import sqlite3
import threading
import time

DATA_DIR = os.environ.get("APPGLANCE_DATA", "/data")
DB_PATH = os.path.join(DATA_DIR, "appglance.db")

_local = threading.local()
write_lock = threading.RLock()

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS monitors (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        kind TEXT NOT NULL DEFAULT 'http',
        host TEXT NOT NULL DEFAULT '',
        port INTEGER NOT NULL DEFAULT 80,
        scheme TEXT NOT NULL DEFAULT 'http',
        path TEXT NOT NULL DEFAULT '/',
        expect TEXT NOT NULL DEFAULT '200-399',
        keyword TEXT NOT NULL DEFAULT '',
        verify_tls INTEGER NOT NULL DEFAULT 0,
        interval INTEGER NOT NULL DEFAULT 60,
        timeout INTEGER NOT NULL DEFAULT 10,
        failures INTEGER NOT NULL DEFAULT 3,
        enabled INTEGER NOT NULL DEFAULT 1,
        public INTEGER NOT NULL DEFAULT 0,
        muted_until INTEGER NOT NULL DEFAULT 0,
        group_name TEXT NOT NULL DEFAULT '',
        sort INTEGER NOT NULL DEFAULT 0,
        source TEXT NOT NULL DEFAULT 'manual',
        catalog_id TEXT NOT NULL DEFAULT '',
        created INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'unknown',
        status_since INTEGER NOT NULL DEFAULT 0,
        fail_count INTEGER NOT NULL DEFAULT 0,
        last_check INTEGER NOT NULL DEFAULT 0,
        last_latency INTEGER,
        last_code INTEGER,
        last_error TEXT NOT NULL DEFAULT '',
        cert_expires INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS checks (
        monitor_id INTEGER NOT NULL,
        ts INTEGER NOT NULL,
        up INTEGER NOT NULL,
        latency INTEGER,
        code INTEGER
    )""",
    "CREATE INDEX IF NOT EXISTS checks_mon_ts ON checks (monitor_id, ts)",
    """CREATE TABLE IF NOT EXISTS hourly (
        monitor_id INTEGER NOT NULL,
        hour INTEGER NOT NULL,
        total INTEGER NOT NULL DEFAULT 0,
        up INTEGER NOT NULL DEFAULT 0,
        lat_sum INTEGER NOT NULL DEFAULT 0,
        lat_n INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (monitor_id, hour)
    )""",
    """CREATE TABLE IF NOT EXISTS incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        monitor_id INTEGER NOT NULL,
        started INTEGER NOT NULL,
        ended INTEGER,
        reason TEXT NOT NULL DEFAULT ''
    )""",
    "CREATE INDEX IF NOT EXISTS incidents_mon ON incidents (monitor_id, started)",
    """CREATE TABLE IF NOT EXISTS channels (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        name TEXT NOT NULL,
        config TEXT NOT NULL DEFAULT '{}',
        enabled INTEGER NOT NULL DEFAULT 1,
        on_down INTEGER NOT NULL DEFAULT 1,
        on_up INTEGER NOT NULL DEFAULT 1,
        on_new_app INTEGER NOT NULL DEFAULT 1,
        on_cert INTEGER NOT NULL DEFAULT 1,
        created INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS seen_ports (
        port INTEGER PRIMARY KEY,
        scheme TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        ignored INTEGER NOT NULL DEFAULT 0
    )""",
    """CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        kind TEXT NOT NULL,
        monitor_id INTEGER,
        text TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS events_ts ON events (ts)",
]

DEFAULT_SETTINGS = {
    "nas_host": "",
    "interval": "60",
    "timeout": "10",
    "failures": "3",
    "retention_days": "90",
    "public_enabled": "0",
    "public_token": "",
    "public_title": "Service status",
    "watch_new_apps": "1",
    "watch_hour": "4",
    "cert_warn_days": "14",
    "timezone": "",
    "language": "",
    "base_url": "",
}


def conn():
    c = getattr(_local, "conn", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.execute("PRAGMA foreign_keys=ON")
        _local.conn = c
    return c


def init():
    os.makedirs(DATA_DIR, exist_ok=True)
    old = os.umask(0o077)
    try:
        c = conn()
        with write_lock:
            for stmt in SCHEMA:
                c.execute(stmt)
            for k, v in DEFAULT_SETTINGS.items():
                c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))
            c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('schema', '1')")
    finally:
        os.umask(old)


def q(sql, args=()):
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def q1(sql, args=()):
    r = conn().execute(sql, args).fetchone()
    return dict(r) if r else None


def run(sql, args=()):
    with write_lock:
        cur = conn().execute(sql, args)
        return cur.lastrowid


def many(statements):
    """Run several (sql, args) pairs in one transaction."""
    with write_lock:
        c = conn()
        c.execute("BEGIN")
        try:
            for sql, args in statements:
                c.execute(sql, args)
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise


def get_setting(key, default=None):
    r = q1("SELECT value FROM settings WHERE key = ?", (key,))
    if r is None:
        return DEFAULT_SETTINGS.get(key, default)
    return r["value"]


def get_int(key, default=0):
    try:
        return int(get_setting(key, str(default)))
    except (TypeError, ValueError):
        return default


def set_setting(key, value):
    run("INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))


def all_settings():
    out = dict(DEFAULT_SETTINGS)
    for r in q("SELECT key, value FROM settings"):
        out[r["key"]] = r["value"]
    return out


def add_event(kind, text, monitor_id=None):
    run("INSERT INTO events (ts, kind, monitor_id, text) VALUES (?, ?, ?, ?)",
        (int(time.time()), kind, monitor_id, text))


def channel_config(row):
    try:
        return json.loads(row["config"] or "{}")
    except ValueError:
        return {}
