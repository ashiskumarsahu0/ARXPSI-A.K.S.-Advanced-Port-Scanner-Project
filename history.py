
import json
from datetime import datetime, timezone

from psycopg.types.json import Jsonb

from database.neon_connection import get_neon_connection


def initialize_database():
    """Verify the PostgreSQL scan history table exists."""
    with get_neon_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT 1
                FROM public.scan_history
                LIMIT 0
            """)

    print("PostgreSQL scan history table verified successfully!")


def save_scan(target, results, assessment):
    """Save one completed scan and its assessment to Neon."""

    if not isinstance(target, str) or not target.strip():
        raise ValueError("A valid scan target is required.")

    if not isinstance(results, list):
        raise TypeError("Scan results must be a list.")

    if not isinstance(assessment, dict):
        raise TypeError("Assessment must be a dictionary.")

    open_ports = sum(
        1 for item in results
        if isinstance(item, dict)
        and str(item.get("state", "")).upper() == "OPEN"
    )

    risk_score = assessment.get("score", 0)
    risk_level = assessment.get("severity", "UNKNOWN")

    if not isinstance(risk_score, (int, float)):
        raise ValueError("Risk score must be numeric.")

    if not 0 <= risk_score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")

    scan_time = datetime.now(timezone.utc)

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                INSERT INTO public.scan_history (
                    target,
                    scan_time,
                    total_ports,
                    open_ports,
                    risk_score,
                    risk_level,
                    results
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
            """, (
                target.strip(),
                scan_time,
                len(results),
                open_ports,
                risk_score,
                str(risk_level),
                Jsonb(results)
            ))

            row = cursor.fetchone()

            if not row:
                raise RuntimeError("Scan record was not returned.")

            return row["id"]


def get_scan_history(limit=None):
    """Retrieve scan summaries, newest first."""

    query = """
        SELECT
            id,
            target,
            scan_time::text AS scan_time,
            total_ports,
            open_ports,
            risk_score,
            risk_level
        FROM public.scan_history
        ORDER BY id DESC
    """

    parameters = ()

    if limit is not None:
        if not isinstance(limit, int) or limit < 1:
            raise ValueError("Limit must be a positive integer.")

        query += " LIMIT %s"
        parameters = (limit,)

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(query, parameters)
            return cursor.fetchall()


def get_scan_details(scan_id=None):
    """Retrieve detailed scan records, including port results."""

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            if scan_id is not None:
                cursor.execute("""
                    SELECT *
                    FROM public.scan_history
                    WHERE id = %s
                """, (scan_id,))

            else:
                cursor.execute("""
                    SELECT *
                    FROM public.scan_history
                    ORDER BY id DESC
                """)

            records = cursor.fetchall()

            for record in records:
                data = record.get("results")

                if isinstance(data, str):
                    try:
                        record["results"] = json.loads(data)
                    except json.JSONDecodeError:
                        record["results"] = []

                elif data is None:
                    record["results"] = []

            return records
