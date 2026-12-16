"""
SQLite storage for alerts.

Each function opens its own short-lived connection. SQLite connections must not
be shared between threads by default, and NiceGUI may call us from different
threads, so a fresh connection per call is the simplest safe option. Opening a
local SQLite file is cheap, and alerts are rare compared to packets.
"""

import sqlite3
from contextlib import closing

from detector.engine import Alert

DB_PATH = "netwatch.db"


def _connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(path)


def init_db(path: str = DB_PATH) -> None:
    """Create the alerts table if it does not exist yet."""
    with closing(_connect(path)) as conn, conn:   # `with conn` commits on success
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                time      REAL NOT NULL,
                severity  TEXT NOT NULL,
                type      TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                details   TEXT NOT NULL
            )
            """
        )


def save_alert(alert: Alert, path: str = DB_PATH) -> None:
    """Store one alert. Uses ? placeholders: values come from network packets,
    i.e. potentially from an attacker, so they must never be formatted into SQL."""
    with closing(_connect(path)) as conn, conn:
        conn.execute(
            "INSERT INTO alerts (time, severity, type, source_ip, details) VALUES (?, ?, ?, ?, ?)",
            (alert.time, alert.severity, alert.type, alert.source_ip, alert.details),
        )


def load_alerts(limit: int = 100, path: str = DB_PATH) -> list[Alert]:
    """Return the newest `limit` alerts, newest first."""
    with closing(_connect(path)) as conn:
        rows = conn.execute(
            "SELECT time, severity, type, source_ip, details FROM alerts "
            "ORDER BY time DESC LIMIT ?",
            (limit,),
        ).fetchall()
    # column order matches the Alert fields, so each row unpacks straight into Alert
    return [Alert(*row) for row in rows]