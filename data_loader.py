
"""
ARXPSI Dashboard - Scan History Data Loader
Phase 16.3
"""

import pandas as pd

from database.history import get_scan_history
from database.history import get_scan_details
import json
from pathlib import Path



def load_scan_history():
    """Load saved scan history from the ARXPSI database."""

    try:
        records = get_scan_history()

        if not records:
            return pd.DataFrame()

        df = pd.DataFrame(records)

        expected_columns = [
            "id",
            "target",
            "scan_time",
            "total_ports",
            "open_ports",
            "risk_score",
            "risk_level"
        ]

        # Keep only available expected columns.
        available = [
            column for column in expected_columns
            if column in df.columns
        ]

        df = df[available].copy()

        if "scan_time" in df.columns:
            df["scan_time"] = pd.to_datetime(
                df["scan_time"],
                errors="coerce"
            )

        for column in [
            "total_ports",
            "open_ports",
            "risk_score"
        ]:
            if column in df.columns:
                df[column] = pd.to_numeric(
                    df[column],
                    errors="coerce"
                ).fillna(0)

        return df

    except Exception as error:
        raise RuntimeError(
            f"Unable to load ARXPSI scan history: {error}"
        ) from error



    def load_port_analysis(scan_id=None):
        """Load detailed port results from saved ARXPSI scans."""

        records = get_scan_details(scan_id)

        if not records:
            return None, pd.DataFrame()

        latest = records[0]

        results = latest.get("results", [])

        df = pd.DataFrame(results)

        return latest, df

    
from database.history import get_scan_details
import pandas as pd


def load_port_analysis(scan_id=None):
    """
    Load detailed port scan results from SQLite.
    """

    records = get_scan_details(scan_id)

    if not records:
        return None, pd.DataFrame()

    latest = records[0]

    results = latest.get("results", [])

    if not isinstance(results, list):
        results = []

    df = pd.DataFrame(results)

    return latest, df


def load_software_inventory(target=None):
    """Load the latest software inventory report."""

    reports_dir = Path("reports")

    if not reports_dir.exists():
        return None

    if target:
        safe_target = (
            str(target)
            .replace(".", "_")
            .replace(":", "_")
            .replace("/", "_")
            .replace("\\", "_")
        )

        search_dir = reports_dir / safe_target

        if not search_dir.exists():
            return None

        files = list(
            search_dir.glob("software_inventory_*.json")
        )
    else:
        files = list(
            reports_dir.rglob("software_inventory_*.json")
        )

    files.sort(
        key=lambda file: file.stat().st_mtime,
        reverse=True
    )

    for filepath in files:
        try:
            with filepath.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if (
                isinstance(data, dict)
                and isinstance(data.get("inventory"), list)
            ):
                return data

        except (OSError, json.JSONDecodeError) as error:
            print(f"Inventory loading error: {error}")

    return None
