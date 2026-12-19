
import sqlite3
import json
from datetime import datetime

DATABASE = "scan_history.db"


def initialize_database():
    with sqlite3.connect(DATABASE) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scan_time TEXT NOT NULL,
                total_ports INTEGER,
                open_ports INTEGER DEFAULT 0,
                risk_score INTEGER DEFAULT 0,
                risk_level TEXT DEFAULT 'UNKNOWN',
                results TEXT
            )
        """)

        # Add missing columns if an older database already exists.
        existing = {
            row[1] for row in
            connection.execute("PRAGMA table_info(scan_history)")
        }

        migrations = {
            "open_ports": "INTEGER DEFAULT 0",
            "risk_score": "INTEGER DEFAULT 0",
            "risk_level": "TEXT DEFAULT 'UNKNOWN'",
            "results": "TEXT"
        }

        for column, definition in migrations.items():
            if column not in existing:
                connection.execute(
                    f"ALTER TABLE scan_history ADD COLUMN "
                    f"{column} {definition}"
                )


def save_scan(target, results, assessment):
    open_ports = sum(
        1 for item in results
        if item.get("state") == "OPEN"
    )

    with sqlite3.connect(DATABASE) as connection:
        connection.execute("""
            INSERT INTO scan_history
            (target, scan_time, total_ports, open_ports,
             risk_score, risk_level, results)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            target,
            datetime.now().isoformat(),
            len(results),
            open_ports,
            assessment.get("score", 0),
            assessment.get("severity", "UNKNOWN"),
            json.dumps(results)
        ))


def get_scan_history():
    with sqlite3.connect(DATABASE) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("""
            SELECT id, target, scan_time, total_ports,
                   open_ports, risk_score, risk_level
            FROM scan_history
            ORDER BY id DESC
        """).fetchall()

        return [dict(row) for row in rows]

def get_scan_details(scan_id=None):
    """
    Retrieve detailed scan records, including individual port results.

    Args:
        scan_id: Optional scan ID. If omitted, return all records.

    Returns:
        List of scan dictionaries with parsed results.
    """

    with sqlite3.connect(DATABASE) as connection:
        connection.row_factory = sqlite3.Row

        if scan_id is not None:
            rows = connection.execute("""
                SELECT *
                FROM scan_history
                WHERE id = ?
            """, (scan_id,)).fetchall()
        else:
            rows = connection.execute("""
                SELECT *
                FROM scan_history
                ORDER BY id DESC
            """).fetchall()

        records = []

        for row in rows:
            record = dict(row)

            try:
                record["results"] = json.loads(
                    record.get("results") or "[]"
                )
            except (json.JSONDecodeError, TypeError):
                record["results"] = []

            records.append(record)

        return records
