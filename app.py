
"""
ARXPSI Security Dashboard
A.K.S. Advanced Port Scanner

Dashboard data source:
- Neon PostgreSQL scan history
- Local ARXPSI JSON reports

Run from the project root:
python -m streamlit run dashboard/app.py
"""

import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
import requests

from database.history import (
    get_scan_history,
    get_scan_details
)

from database.neon_connection import get_neon_connection


# ============================================================
# 1. APPLICATION CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="ARXPSI Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "reports"

APP_NAME = "ARXPSI"
APP_VERSION = "3.1.0"
DATABASE_NAME = "Neon PostgreSQL"
# ============================================================
# AUTHENTICATION CONFIGURATION
# ============================================================

API_BASE_URL = "http://127.0.0.1:8000"

if "auth_token" not in st.session_state:
    st.session_state.auth_token = None

if "auth_user" not in st.session_state:
    st.session_state.auth_user = None


def authenticate_with_api(username, password):
    """Authenticate using the existing FastAPI login endpoint."""

    try:
        response = requests.post(
            f"{API_BASE_URL}/api/auth/login",
            data={
                "username": username,
                "password": password
            },
            timeout=10
        )

        if response.status_code == 401:
            return None, "Incorrect username or password."

        response.raise_for_status()

        token_data = response.json()
        token = token_data["access_token"]

        user_response = requests.get(
            f"{API_BASE_URL}/api/auth/me",
            headers={
                "Authorization": f"Bearer {token}"
            },
            timeout=10
        )

        user_response.raise_for_status()

        return {
            "token": token,
            "user": user_response.json()
        }, None

    except requests.RequestException:
        return None, (
            "Cannot connect to authentication API. "
            "Make sure FastAPI is running."
        )

    except (KeyError, ValueError):
        return None, "Invalid authentication API response."


def logout_from_api():
    """Record logout and clear local Streamlit authentication."""

    token = st.session_state.get("auth_token")

    if token:
        try:
            requests.post(
                f"{API_BASE_URL}/api/auth/logout",
                headers={
                    "Authorization": f"Bearer {token}"
                },
                timeout=5
            )
        except requests.RequestException:
            pass

    st.session_state.auth_token = None
    st.session_state.auth_user = None
    st.rerun()


def show_login_page():
    """Display ARXPSI login interface."""

    st.markdown(
        """
        <div style="text-align:center; padding:50px 0 20px;">
            <h1 style="color:#00e5ff;">🛡️ ARXPSI</h1>
            <h3 style="color:white;">Security Assessment Platform</h3>
            <p style="color:#999;">
                A.K.S. Advanced Port Scanner
            </p>
        </div>
        """,
        unsafe_allow_html=True
    )

    left, center, right = st.columns([1, 1.2, 1])

    with center:
        with st.form("arxpsi_login_form"):

            st.subheader("Sign in")

            username = st.text_input(
                "Username",
                placeholder="Enter your username"
            )

            password = st.text_input(
                "Password",
                type="password",
                placeholder="Enter your password"
            )

            submitted = st.form_submit_button(
                "LOGIN",
                width="stretch"
            )

            if submitted:

                if not username.strip() or not password:
                    st.warning("Enter your username and password.")

                else:
                    with st.spinner("Authenticating..."):

                        result, error = authenticate_with_api(
                            username.strip(),
                            password
                        )

                    if error:
                        st.error(error)

                    else:
                        st.session_state.auth_token = result["token"]
                        st.session_state.auth_user = result["user"]
                        st.rerun()

    st.caption("Authorized users only | ARXPSI Security Platform")


# ============================================================
# 2. THEME AND CSS
# ============================================================

st.markdown(
    """
    <style>

    /* Main dashboard background */
    .stApp {
        background-color: #101820 !important;
        color: #FFFFFF !important;
    }

    /* Main content area */
    [data-testid="stAppViewContainer"] {
        background-color: #101820 !important;
        opacity: 1 !important;
    }

    [data-testid="stMain"] {
        background-color: #101820 !important;
    }

    [data-testid="stAppViewBlockContainer"] {
        opacity: 1 !important;
    }

    /* Sidebar */
    [data-testid="stSidebar"] {
        background-color: #17232D !important;
        border-right: 1px solid #00D9F5 !important;
    }

    [data-testid="stSidebar"] * {
        color: #F5F7FA !important;
        opacity: 1 !important;
    }

    /* Header */
    [data-testid="stHeader"] {
        background-color: #101820 !important;
    }

    /* Headings */
    h1, h2, h3, h4 {
        color: #00E5FF !important;
        opacity: 1 !important;
    }

    /* General text */
    p, label, span, li {
        color: #E8EDF2 !important;
        opacity: 1 !important;
    }

    /* Metric cards */
    div[data-testid="stMetric"] {
        background-color: #1B2935 !important;
        border: 1px solid #345064 !important;
        padding: 18px !important;
        border-radius: 12px !important;
        opacity: 1 !important;
    }

    div[data-testid="stMetricLabel"] {
        color: #D5E1EA !important;
    }

    div[data-testid="stMetricValue"] {
        color: #00E5FF !important;
        opacity: 1 !important;
    }

    /* Buttons */
    .stButton button {
        background-color: #00BCD4 !important;
        color: #07131A !important;
        border-radius: 8px !important;
        border: none !important;
        font-weight: bold !important;
        opacity: 1 !important;
    }

    .stButton button:hover {
        background-color: #00E5FF !important;
        color: #000000 !important;
    }

    /* Navigation */
    [data-testid="stSidebar"] [role="radiogroup"] label {
        color: #FFFFFF !important;
    }

    /* Dataframes */
    [data-testid="stDataFrame"] {
        background-color: #17232D !important;
        border: 1px solid #345064 !important;
        border-radius: 10px !important;
    }

    /* Inputs */
    input, textarea {
        background-color: #1B2935 !important;
        color: #FFFFFF !important;
    }

    /* Dividers */
    hr {
        border-color: #345064 !important;
    }

    </style>
    """,
    unsafe_allow_html=True
)

# ============================================================
# AUTHENTICATION GATE
# ============================================================

if not st.session_state.auth_token:

    show_login_page()
    st.stop()

# Verify token and retrieve the current role from FastAPI.

try:
    response = requests.get(
        f"{API_BASE_URL}/api/auth/me",
        headers={
            "Authorization": (
                f"Bearer {st.session_state.auth_token}"
            )
        },
        timeout=10
    )

    if response.status_code == 401:
        st.session_state.auth_token = None
        st.session_state.auth_user = None
        st.rerun()

    response.raise_for_status()

    st.session_state.auth_user = response.json()

except requests.RequestException:
    st.error("Authentication API is unavailable.")
    st.stop()

current_user = st.session_state.auth_user
current_role = current_user["role"].upper()


# ============================================================
# 3. DATA LOADING
# ============================================================

def read_json(filepath):
    """Read a JSON file safely."""

    try:

        with filepath.open(
            "r",
            encoding="utf-8"
        ) as file:

            return json.load(file)

    except (
        OSError,
        json.JSONDecodeError,
        UnicodeDecodeError
    ):

        return None


def load_json_reports(pattern):
    """Find and load matching JSON reports."""

    if not REPORTS_DIR.exists():
        return []

    reports = []

    try:

        files = sorted(
            REPORTS_DIR.rglob(pattern),
            key=lambda file: file.stat().st_mtime,
            reverse=True
        )

    except OSError:
        return []

    for filepath in files:

        data = read_json(filepath)

        if data is not None:

            reports.append({
                "path": filepath,
                "data": data
            })

    return reports


def load_scan_history():
    """Load scan summaries from Neon PostgreSQL."""

    try:

        records = get_scan_history()

        if not records:
            return pd.DataFrame()

        return pd.DataFrame(records)

    except Exception as error:

        st.error(
            f"Scan history database error: {error}"
        )

        return pd.DataFrame()


def load_scan_details(scan_id=None):
    """Load detailed scan records from Neon."""

    try:
        return get_scan_details(scan_id)

    except Exception as error:

        st.error(
            f"Scan details database error: {error}"
        )

        return []


def load_software_inventory(target=None):
    """Load the latest matching software inventory."""

    reports = load_json_reports(
        "software_inventory_*.json"
    )

    for report in reports:

        data = report["data"]

        if not isinstance(data, dict):
            continue

        if not isinstance(data.get("inventory"), list):
            continue

        if target and data.get("target") != target:
            continue

        return data

    return None


def load_latest_json_report(filename):
    """Load the newest matching report."""

    reports = load_json_reports(filename)

    if reports:
        return reports[0]["data"]

    return None


# ============================================================
# 4. COMMON HELPERS
# ============================================================

def section_heading(title, subtitle=None):

    st.title(title)

    if subtitle:
        st.caption(subtitle)

    st.divider()


def safe_dataframe(data):

    if isinstance(data, list):
        return pd.DataFrame(data)

    if isinstance(data, dict):
        return pd.DataFrame([data])

    return pd.DataFrame()


def find_records(data, preferred_keys):
    """Extract a list from common report structures."""

    if isinstance(data, list):
        return data

    if isinstance(data, dict):

        for key in preferred_keys:

            value = data.get(key)

            if isinstance(value, list):
                return value

    return []


def latest_target(history):

    if (
        not history.empty
        and "target" in history.columns
    ):

        return str(history.iloc[0]["target"])

    return None


def show_empty(message):
    st.info(message)


def numeric_column(data, column):
    """Convert a DataFrame column to numeric values."""

    if column not in data.columns:
        return pd.Series([0] * len(data), index=data.index)

    return pd.to_numeric(
        data[column],
        errors="coerce"
    ).fillna(0)


def get_inventory_records(inventory_data):

    if not isinstance(inventory_data, dict):
        return []

    records = inventory_data.get("inventory", [])

    return records if isinstance(records, list) else []



# ============================================================
# 5. ROLE-BASED SIDEBAR NAVIGATION
# ============================================================

ROLE_PAGES = {
    "ADMIN": [
        "Dashboard",
        "Scan Overview",
        "Port Analysis",
        "Risk Prioritization",
        "Software Inventory",
        "CVE Intelligence",
        "Evidence Integrity",
        "Reports",
        "Settings",
    ],
    "ANALYST": [
        "Dashboard",
        "Scan Overview",
        "Port Analysis",
        "Risk Prioritization",
        "Software Inventory",
        "CVE Intelligence",
        "Evidence Integrity",
        "Reports",
    ],
    "VIEWER": [
        "Dashboard",
        "Scan Overview",
        "Port Analysis",
        "Risk Prioritization",
        "Software Inventory",
        "CVE Intelligence",
        "Evidence Integrity",
        "Reports",
    ],
}

with st.sidebar:

    st.markdown("# 🛡️ ARXPSI")
    st.caption("A.K.S. ADVANCED PORT SCANNER")
    st.divider()

    st.markdown("### Logged-in User")
    st.write(f"**Username:** {current_user['username']}")
    st.write(f"**Role:** {current_role}")

    st.divider()

    allowed_pages = ROLE_PAGES.get(current_role, [])

    if not allowed_pages:
        st.error("Unrecognized user role.")
        st.stop()

    page = st.radio(
        "NAVIGATION",
        allowed_pages,
        key="arxpsi_navigation"
    )

    st.divider()

    if st.button("Logout", width="stretch"):
        logout_from_api()

    st.caption("SECURITY ASSESSMENT PLATFORM")
    st.caption("Authorized use only")


# ============================================================
# 6. LOAD SHARED DATA
# ============================================================

history = load_scan_history()

target = latest_target(history)

inventory_data = load_software_inventory(target)

scan_records = load_scan_details()

latest_scan = (
    scan_records[0]
    if scan_records
    else None
)

latest_results = (
    latest_scan.get("results", [])
    if latest_scan
    else []
)

latest_df = safe_dataframe(latest_results)


# ============================================================
# 7. DASHBOARD
# ============================================================

if page == "Dashboard":

    section_heading(
        "ARXPSI Security Dashboard",
        "Network security assessment and vulnerability intelligence"
    )

    if history.empty:

        show_empty(
            "No scan history available. "
            "Run an authorized ARXPSI scan first."
        )

    else:

        total_scans = len(history)

        total_ports = int(
            numeric_column(
                history,
                "total_ports"
            ).sum()
        )

        total_open = int(
            numeric_column(
                history,
                "open_ports"
            ).sum()
        )

        latest_risk = int(
            numeric_column(
                history,
                "risk_score"
            ).iloc[0]
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total Scans",
            total_scans
        )

        col2.metric(
            "Ports Checked",
            total_ports
        )

        col3.metric(
            "Open Ports",
            total_open
        )

        col4.metric(
            "Latest Risk Score",
            f"{latest_risk}/100"
        )

        st.divider()

        left, right = st.columns(2)

        with left:

            st.subheader("Scan Activity")

            activity = history.copy()

            if "scan_time" in activity.columns:

                activity["scan_time"] = pd.to_datetime(
                    activity["scan_time"],
                    errors="coerce"
                )

                activity = activity.dropna(
                    subset=["scan_time"]
                )

                if not activity.empty:

                    fig = px.line(
                        activity.sort_values("scan_time"),
                        x="scan_time",
                        y="total_ports",
                        markers=True,
                        title="Ports Checked Over Time"
                    )

                    st.plotly_chart(
                        fig,
                        width="stretch"
                    )

        with right:

            st.subheader("Risk Distribution")

            if "risk_level" in history.columns:

                risk_counts = (
                    history["risk_level"]
                    .fillna("UNKNOWN")
                    .value_counts()
                    .reset_index()
                )

                risk_counts.columns = [
                    "Risk Level",
                    "Count"
                ]

                fig = px.pie(
                    risk_counts,
                    names="Risk Level",
                    values="Count",
                    hole=0.5
                )

                st.plotly_chart(
                    fig,
                    width="stretch"
                )

        st.subheader("Recent Scan History")

        st.dataframe(
            history.head(10),
            width="stretch",
            hide_index=True
        )


# ============================================================
# 8. SCAN OVERVIEW
# ============================================================

elif page == "Scan Overview":

    section_heading(
        "Scan Overview",
        "Review stored network scan results"
    )

    if history.empty:

        show_empty("No scan history found.")

    else:

        st.subheader("Select Scan")

        scan_options = {}

        for row in history.itertuples():

            scan_id = getattr(row, "id", None)
            scan_target = getattr(row, "target", "Unknown")
            scan_time = getattr(row, "scan_time", "Unknown")

            scan_options[
                f"ID {scan_id} | {scan_target} | {scan_time}"
            ] = scan_id

        selected = st.selectbox(
            "Scan history",
            list(scan_options.keys())
        )

        selected_id = scan_options[selected]

        details = load_scan_details(selected_id)

        if details:

            record = details[0]

            results = record.get("results", [])

            st.write(
                "**Target:**",
                record.get("target")
            )

            st.write(
                "**Scan time:**",
                record.get("scan_time")
            )

            col1, col2, col3, col4 = st.columns(4)

            col1.metric(
                "Total Ports",
                record.get("total_ports", 0)
            )

            col2.metric(
                "Open Ports",
                record.get("open_ports", 0)
            )

            col3.metric(
                "Risk Score",
                f"{record.get('risk_score', 0)}/100"
            )

            col4.metric(
                "Risk Level",
                record.get("risk_level", "UNKNOWN")
            )

            st.subheader("Stored Scan Results")

            df = safe_dataframe(results)

            if not df.empty:

                st.dataframe(
                    df,
                    width="stretch",
                    hide_index=True
                )

                st.download_button(
                    "Download Selected Scan CSV",
                    df.to_csv(index=False).encode("utf-8"),
                    "arxpsi_selected_scan.csv",
                    "text/csv"
                )

            else:

                show_empty(
                    "This scan has no stored port results."
                )

        else:

            show_empty(
                "Selected scan details were not found."
            )


# ============================================================
# 9. PORT ANALYSIS
# ============================================================

elif page == "Port Analysis":

    section_heading(
        "Port Analysis",
        "Analyze port states, protocols and detected services"
    )

    if latest_df.empty:

        show_empty(
            "No detailed port results available."
        )

    else:

        df = latest_df.copy()

        if "state" not in df.columns:
            df["state"] = "UNKNOWN"

        states = (
            df["state"]
            .fillna("UNKNOWN")
            .astype(str)
            .str.upper()
        )

        open_count = int(
            (states == "OPEN").sum()
        )

        closed_count = int(
            (states == "CLOSED").sum()
        )

        filtered_count = int(
            states.str.contains("FILTERED").sum()
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Ports", len(df))
        col2.metric("Open", open_count)
        col3.metric("Closed", closed_count)
        col4.metric("Filtered", filtered_count)

        st.divider()

        left, right = st.columns(2)

        with left:

            state_counts = (
                states.value_counts().reset_index()
            )

            state_counts.columns = [
                "State",
                "Count"
            ]

            fig = px.pie(
                state_counts,
                names="State",
                values="Count",
                hole=0.5,
                title="Port State Distribution"
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )

        with right:

            if "protocol" in df.columns:

                protocol_counts = (
                    df["protocol"]
                    .fillna("UNKNOWN")
                    .value_counts()
                    .reset_index()
                )

                protocol_counts.columns = [
                    "Protocol",
                    "Count"
                ]

                fig = px.bar(
                    protocol_counts,
                    x="Protocol",
                    y="Count",
                    title="Protocol Distribution"
                )

                st.plotly_chart(
                    fig,
                    width="stretch"
                )

        st.subheader("Open Ports")

        open_df = df[
            df["state"]
            .astype(str)
            .str.upper() == "OPEN"
        ]

        st.dataframe(
            open_df,
            width="stretch",
            hide_index=True
        )

        st.subheader("Service Distribution")

        if "service" in df.columns:

            service_counts = (
                df["service"]
                .fillna("UNKNOWN")
                .value_counts()
                .reset_index()
            )

            service_counts.columns = [
                "Service",
                "Count"
            ]

            st.dataframe(
                service_counts,
                width="stretch",
                hide_index=True
            )

        st.download_button(
            "Download Port Analysis CSV",
            df.to_csv(index=False).encode("utf-8"),
            "arxpsi_port_analysis.csv",
            "text/csv"
        )


# ============================================================
# 10. RISK PRIORITIZATION
# ============================================================

elif page == "Risk Prioritization":

    section_heading(
        "Risk Prioritization",
        "Review project-defined security risk assessments"
    )

    if history.empty:

        show_empty(
            "No risk assessment data available."
        )

    else:

        df = history.copy()

        df["risk_score"] = numeric_column(
            df,
            "risk_score"
        )

        st.subheader("Risk Summary")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Latest Risk Score",
            f"{int(df.iloc[0]['risk_score'])}/100"
        )

        col2.metric(
            "Highest Recorded Score",
            f"{int(df['risk_score'].max())}/100"
        )

        col3.metric(
            "Assessments",
            len(df)
        )

        st.divider()

        if "risk_level" in df.columns:

            risk_counts = (
                df["risk_level"]
                .fillna("UNKNOWN")
                .value_counts()
                .reset_index()
            )

            risk_counts.columns = [
                "Risk Level",
                "Count"
            ]

            fig = px.pie(
                risk_counts,
                names="Risk Level",
                values="Count",
                hole=0.5,
                title="Risk Level Distribution"
            )

            st.plotly_chart(
                fig,
                width="stretch"
            )

        if "scan_time" in df.columns:

            df["scan_time"] = pd.to_datetime(
                df["scan_time"],
                errors="coerce"
            )

            chart_df = df.dropna(
                subset=["scan_time"]
            )

            if not chart_df.empty:

                fig = px.line(
                    chart_df.sort_values("scan_time"),
                    x="scan_time",
                    y="risk_score",
                    markers=True,
                    title="Risk Score History"
                )

                st.plotly_chart(
                    fig,
                    width="stretch"
                )

        st.subheader("Risk Assessment Records")

        st.dataframe(
            df,
            width="stretch",
            hide_index=True
        )

        st.caption(
            "Risk scores are ARXPSI project-defined estimates, "
            "not official CVSS scores."
        )


# ============================================================
# 11. SOFTWARE INVENTORY
# ============================================================

elif page == "Software Inventory":

    section_heading(
        "Software Inventory",
        "Software fingerprinting and service identification"
    )

    if inventory_data is None:

        show_empty(
            "No software inventory report found. "
            "Generate an inventory using ARXPSI first."
        )

    else:

        inventory = get_inventory_records(
            inventory_data
        )

        df = safe_dataframe(inventory)

        total_services = inventory_data.get(
            "total_services",
            len(inventory)
        )

        identified = inventory_data.get(
            "identified_products",
            sum(
                1
                for item in inventory
                if str(
                    item.get("product", "UNKNOWN")
                ).upper() != "UNKNOWN"
            )
        )

        unknown = sum(
            1
            for item in inventory
            if str(
                item.get("product", "UNKNOWN")
            ).upper() == "UNKNOWN"
        )

        cve_candidates = sum(
            len(item.get("possible_cves", []))
            for item in inventory
            if isinstance(
                item.get("possible_cves", []),
                list
            )
        )

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total Services",
            total_services
        )

        col2.metric(
            "Identified Products",
            identified
        )

        col3.metric(
            "Unknown Products",
            unknown
        )

        col4.metric(
            "CVE Candidates",
            cve_candidates
        )

        st.divider()

        st.write(
            "**Target:**",
            inventory_data.get("target")
        )

        st.write(
            "**Generated:**",
            inventory_data.get("generated_at_utc", "N/A")
        )

        if not df.empty:

            st.subheader("Detection Confidence")

            if "confidence" in df.columns:

                confidence_counts = (
                    df["confidence"]
                    .fillna("UNKNOWN")
                    .value_counts()
                    .reset_index()
                )

                confidence_counts.columns = [
                    "Confidence",
                    "Count"
                ]

                fig = px.pie(
                    confidence_counts,
                    names="Confidence",
                    values="Count",
                    hole=0.5
                )

                st.plotly_chart(
                    fig,
                    width="stretch"
                )

            st.subheader("Software Records")

            display_columns = [
                "host",
                "port",
                "protocol",
                "service",
                "product",
                "version",
                "category",
                "confidence",
                "detection_method"
            ]

            available = [
                column
                for column in display_columns
                if column in df.columns
            ]

            st.dataframe(
                df[available],
                width="stretch",
                hide_index=True
            )

            st.subheader("CVE Lookup Status")

            cve_columns = [
                "port",
                "product",
                "version",
                "confidence",
                "cve_lookup_status"
            ]

            available = [
                column
                for column in cve_columns
                if column in df.columns
            ]

            if available:

                st.dataframe(
                    df[available],
                    width="stretch",
                    hide_index=True
                )

            st.subheader("Technical Evidence")

            for record in inventory:

                with st.expander(
                    f"Port {record.get('port', 'N/A')} - "
                    f"{record.get('service', 'Unknown')}"
                ):

                    st.json(record)

            st.download_button(
                "Download Software Inventory CSV",
                df.to_csv(index=False).encode("utf-8"),
                "arxpsi_software_inventory.csv",
                "text/csv"
            )

        else:

            show_empty(
                "Inventory contains no records."
            )


# ============================================================
# 12. CVE INTELLIGENCE
# ============================================================

elif page == "CVE Intelligence":

    section_heading(
        "CVE Intelligence",
        "Review vulnerability intelligence and possible CVE matches"
    )

    intelligence = load_latest_json_report(
        "vulnerability_intelligence.json"
    )

    vulnerability = load_latest_json_report(
        "vulnerability_report.json"
    )

    possible_cves = []

    if inventory_data:

        for record in get_inventory_records(inventory_data):

            candidates = record.get(
                "possible_cves",
                []
            )

            if not isinstance(candidates, list):
                continue

            for candidate in candidates:

                if isinstance(candidate, dict):

                    candidate = candidate.copy()

                    candidate["port"] = record.get("port")
                    candidate["product"] = record.get("product")

                    possible_cves.append(candidate)

                elif isinstance(candidate, str):

                    possible_cves.append({
                        "cve_id": candidate,
                        "port": record.get("port"),
                        "product": record.get("product")
                    })

    intelligence_records = find_records(
        intelligence,
        [
            "cve_findings",
            "findings",
            "correlated_findings",
            "correlations"
        ]
    )

    vulnerability_records = find_records(
        vulnerability,
        [
            "findings",
            "vulnerabilities",
            "cve_findings",
            "records"
        ]
    )

    combined = (
        intelligence_records
        + vulnerability_records
        + possible_cves
    )

    st.metric(
        "CVE Records / Candidates",
        len(combined)
    )

    if combined:

        cve_df = safe_dataframe(combined)

        st.subheader("Vulnerability Records")

        st.dataframe(
            cve_df,
            width="stretch",
            hide_index=True
        )

        st.download_button(
            "Download CVE Data",
            cve_df.to_csv(index=False).encode("utf-8"),
            "arxpsi_cve_intelligence.csv",
            "text/csv"
        )

    else:

        show_empty(
            "No CVE records or candidates were found in "
            "the available reports. This does not prove "
            "that the target is free of vulnerabilities."
        )

    if intelligence:

        with st.expander("Raw Intelligence Report"):
            st.json(intelligence)

    if vulnerability:

        with st.expander("Raw Vulnerability Report"):
            st.json(vulnerability)


# ============================================================
# 13. EVIDENCE INTEGRITY
# ============================================================

elif page == "Evidence Integrity":

    section_heading(
        "Evidence Integrity",
        "Review stored ARXPSI evidence and hash verification records"
    )

    evidence = load_latest_json_report(
        "arxpsi_evidence.json"
    )

    if evidence is None:

        evidence = load_latest_json_report(
            "test_evidence.json"
        )

    if evidence is None:

        show_empty(
            "No evidence JSON report found."
        )

    else:

        if isinstance(evidence, dict):

            records = find_records(
                evidence,
                [
                    "records",
                    "evidence",
                    "items",
                    "entries"
                ]
            )

            st.subheader("Evidence Metadata")

            metadata = {
                key: value
                for key, value in evidence.items()
                if not isinstance(value, list)
            }

            st.json(metadata)

        elif isinstance(evidence, list):

            records = evidence

        else:

            records = []

        st.metric(
            "Evidence Records",
            len(records)
        )

        if records:

            evidence_df = safe_dataframe(records)

            st.subheader("Evidence Records")

            st.dataframe(
                evidence_df,
                width="stretch",
                hide_index=True
            )

            st.download_button(
                "Download Evidence CSV",
                evidence_df.to_csv(index=False).encode("utf-8"),
                "arxpsi_evidence.csv",
                "text/csv"
            )

        else:

            show_empty(
                "The evidence file exists, but no recognized "
                "record list was found."
            )

        st.warning(
            "SHA-256 hash comparison can detect changes against "
            "stored hashes. It does not independently prove "
            "authorship or establish a certified chain of custody."
        )


# ============================================================
# 14. REPORTS CENTER
# ============================================================

elif page == "Reports":

    section_heading(
        "Reports Center",
        "Browse and download generated ARXPSI reports"
    )

    if not REPORTS_DIR.exists():

        show_empty(
            "Reports directory does not exist."
        )

    else:

        report_files = sorted(
            [
                file
                for file in REPORTS_DIR.rglob("*")
                if file.is_file()
            ],
            key=lambda file: file.stat().st_mtime,
            reverse=True
        )

        st.metric(
            "Available Files",
            len(report_files)
        )

        if report_files:

            for filepath in report_files:

                relative_path = filepath.relative_to(
                    BASE_DIR
                )

                with st.expander(str(relative_path)):

                    try:

                        file_size = filepath.stat().st_size

                        modified = datetime.fromtimestamp(
                            filepath.stat().st_mtime
                        )

                        st.write(
                            "File size:",
                            f"{file_size:,} bytes"
                        )

                        st.write(
                            "Last modified:",
                            modified.strftime(
                                "%Y-%m-%d %H:%M:%S"
                            )
                        )

                        st.download_button(
                            "Download Report",
                            data=filepath.read_bytes(),
                            file_name=filepath.name,
                            key=f"download_{filepath.relative_to(BASE_DIR)}"
                        )

                    except OSError as error:

                        st.error(
                            f"Could not read report: {error}"
                        )

        else:

            show_empty(
                "No report files found."
            )


# ============================================================
# 15. SETTINGS
# ============================================================

elif page == "Settings":

    section_heading(
        "Settings",
        "ARXPSI dashboard configuration and system information"
    )

    st.subheader("Application")

    st.write(
        "Application:",
        APP_NAME
    )

    st.write(
        "Product:",
        "A.K.S. Advanced Port Scanner"
    )

    st.write(
        "Version:",
        APP_VERSION
    )

    st.write(
        "Dashboard:",
        "Streamlit"
    )

    st.divider()

    st.subheader("Storage Locations")

    st.write(
        "Database:",
        DATABASE_NAME
    )

    st.code(str(REPORTS_DIR))

    st.divider()

    st.subheader("Database Status")

    try:

        with get_neon_connection() as connection:

            with connection.cursor() as cursor:

                cursor.execute(
                    """
                    SELECT
                        current_database() AS database_name
                    """
                )

                database_info = cursor.fetchone()

        st.success(
            "Neon PostgreSQL connected successfully!"
        )

        st.write(
            "Database:",
            database_info["database_name"]
        )

    except Exception as error:

        st.error(
            f"Database connection failed: {error}"
        )

    st.divider()

    st.subheader("Reports Status")

    if REPORTS_DIR.exists():

        st.success(
            "Reports directory found."
        )

    else:

        st.warning(
            "Reports directory not found."
        )

    st.divider()

    st.subheader("Dashboard Refresh")

    if st.button("Refresh Dashboard"):

        st.rerun()

    st.caption(
        "Only scan systems that you own or have explicit "
        "authorization to assess."
    )


# ============================================================
# 16. FOOTER
# ============================================================

st.divider()

st.markdown(
    """
    <div style="
        text-align:center;
        color:#777;
        padding:10px;
    ">
        ARXPSI | A.K.S. Advanced Port Scanner<br>
        Authorized Network Security Assessment Platform
    </div>
    """,
    unsafe_allow_html=True
)
