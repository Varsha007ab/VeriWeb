
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit


DB_PATH = Path(__file__).resolve().parent / "veriweb.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():

    connection = get_connection()

    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                title TEXT,
                scan_status TEXT,
                fraud_risk_score INTEGER,
                privacy_risk_score INTEGER,
                transparency_score INTEGER,
                overall_trust_score INTEGER,
                overall_trust_level TEXT,
                assessment_coverage INTEGER,
                scanned_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.commit()

    finally:
        connection.close()


def save_scan(data):

    connection = get_connection()

    try:
        # Store only the website origin for privacy.
        parsed = urlsplit(data["url"])
        stored_url = f"{parsed.scheme}://{parsed.netloc}"

        cursor = connection.execute("""
            INSERT INTO scans (
                url,
                title,
                scan_status,
                fraud_risk_score,
                privacy_risk_score,
                transparency_score,
                overall_trust_score,
                overall_trust_level,
                assessment_coverage
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            stored_url,
            data.get("title"),
            data.get("scan_status"),
            data.get("fraud_risk_score"),
            data.get("privacy_risk_score"),
            data.get("transparency_score"),
            data.get("overall_trust_score"),
            data.get("overall_trust_level"),
            data.get("assessment_coverage")
        ))

        connection.commit()

        return cursor.lastrowid

    finally:
        connection.close()


def get_scan_history(limit=20):

    limit = max(1, min(limit, 100))

    connection = get_connection()

    try:
        rows = connection.execute("""
            SELECT * FROM scans
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        return [dict(row) for row in rows]

    finally:
        connection.close()


if __name__ == "__main__":
    init_db()
    print("VeriWeb database initialized successfully.")
