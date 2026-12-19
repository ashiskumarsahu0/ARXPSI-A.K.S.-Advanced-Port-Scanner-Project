
import sqlite3
import json
from datetime import datetime, timezone, timedelta

from psycopg.types.json import Jsonb

from database.neon_connection import get_neon_connection


SQLITE_DB = "scan_history.db"
INDIA_TZ = timezone(timedelta(hours=5, minutes=30))


def migrate_scan_history():
    sqlite_connection = sqlite3.connect(SQLITE_DB)
    sqlite_connection.row_factory = sqlite3.Row

    try:
        records = sqlite_connection.execute(
            """
            SELECT id, target, scan_time, total_ports,
                   open_ports, risk_score, risk_level, results
            FROM scan_history
            ORDER BY id
            """
        ).fetchall()

        print(f"SQLite records found: {len(records)}")

        migrated = 0
        skipped = 0

        with get_neon_connection() as pg_connection:
            with pg_connection.cursor() as cursor:

                for record in records:
                    scan_time = datetime.fromisoformat(record["scan_time"])

                    # Treat old timezone-naive timestamps as India local time.
                    if scan_time.tzinfo is None:
                        scan_time = scan_time.replace(tzinfo=INDIA_TZ)

                    raw_results = record["results"]

                    if raw_results:
                        results = (
                            json.loads(raw_results)
                            if isinstance(raw_results, str)
                            else raw_results
                        )
                    else:
                        results = []

                    cursor.execute(
                        """
                        INSERT INTO public.scan_history (
                            id, target, scan_time, total_ports,
                            open_ports, risk_score, risk_level, results
                        )
                        OVERRIDING SYSTEM VALUE
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO NOTHING
                        """,
                        (
                            record["id"],
                            record["target"],
                            scan_time,
                            record["total_ports"] or 0,
                            record["open_ports"] or 0,
                            record["risk_score"] or 0,
                            record["risk_level"] or "UNKNOWN",
                            Jsonb(results),
                        ),
                    )

                    if cursor.rowcount == 1:
                        migrated += 1
                    else:
                        skipped += 1

        print("\nMigration completed.")
        print(f"New records migrated: {migrated}")
        print(f"Existing records skipped: {skipped}")

    finally:
        sqlite_connection.close()


if __name__ == "__main__":
    migrate_scan_history()
