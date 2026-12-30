import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parents[2] / "data" / "sentinelsoc.db"


def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_db():
    with connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                timestamp TEXT, source TEXT, hostname TEXT,
                event_id TEXT, username TEXT, src_ip TEXT,
                action TEXT, status TEXT, message TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                timestamp TEXT, rule TEXT, severity TEXT, title TEXT,
                username TEXT, src_ip TEXT, description TEXT,
                status TEXT DEFAULT 'OPEN', notes TEXT DEFAULT ''
            )
        """)


def save_data(events, alerts):
    with connect() as conn:
        for event in events:
            fingerprint = json.dumps(event, sort_keys=True)
            conn.execute("""
                INSERT OR IGNORE INTO events
                (fingerprint, timestamp, source, hostname, event_id,
                 username, src_ip, action, status, message)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                fingerprint, event.get("timestamp"), event.get("source"),
                event.get("hostname"), event.get("event_id"),
                event.get("username"), event.get("src_ip"),
                event.get("action"), event.get("status"), event.get("message"),
            ))
        for alert in alerts:
            conn.execute("""
                INSERT OR IGNORE INTO alerts
                (alert_id, timestamp, rule, severity, title, username,
                 src_ip, description, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["alert_id"], alert["timestamp"], alert["rule"],
                alert["severity"], alert["title"], alert["username"],
                alert["src_ip"], alert["description"], alert["status"],
            ))


def get_events(limit=1000):
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def get_alerts(limit=500):
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


def update_alert(alert_id, status, notes=""):
    if status not in {"OPEN", "INVESTIGATING", "RESOLVED"}:
        raise ValueError("Invalid alert status.")
    with connect() as conn:
        conn.execute(
            "UPDATE alerts SET status=?, notes=? WHERE alert_id=?",
            (status, notes, alert_id),
        )
