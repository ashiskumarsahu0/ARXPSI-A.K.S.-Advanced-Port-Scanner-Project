
from pathlib import Path
from importlib import import_module
from dotenv import dotenv_values

# --------------------------------------------------
# PROJECT CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"

ENV = dotenv_values(ENV_FILE)

APP_DATABASE_URL = ENV.get("ARXPSI_APP_DATABASE_URL")
ADMIN_DATABASE_URL = ENV.get("DATABASE_URL")


# --------------------------------------------------
# INTERNAL CONNECTION FUNCTION
# --------------------------------------------------

def _connect(database_url):
    if not database_url:
        raise RuntimeError(
            f"Database connection URL is missing in {ENV_FILE}"
        )

    try:
        psycopg = import_module("psycopg")
        dict_row = import_module("psycopg.rows").dict_row
    except ModuleNotFoundError as error:
        if error.name == "psycopg":
            raise RuntimeError(
                "Install psycopg using: "
                "python -m pip install 'psycopg[binary]'"
            ) from error
        raise

    return psycopg.connect(
        database_url,
        connect_timeout=10,
        row_factory=dict_row
    )


# --------------------------------------------------
# APPLICATION CONNECTION
# --------------------------------------------------

def get_neon_connection():
    """
    Restricted application connection.
    Uses arxpsi_app.
    """

    return _connect(APP_DATABASE_URL)


# --------------------------------------------------
# ADMIN CONNECTION
# --------------------------------------------------

def get_neon_admin_connection():
    """
    Administrative connection.
    Use only for migrations and database administration.
    """

    return _connect(ADMIN_DATABASE_URL)


# --------------------------------------------------
# CONNECTION TESTS
# --------------------------------------------------

def test_neon_connection():
    """Test the restricted application connection."""

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT
                    version() AS version,
                    current_database() AS database_name,
                    current_user AS database_user
            """)

            return cursor.fetchone()


def test_admin_connection():
    """Test the owner connection."""

    with get_neon_admin_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT
                    current_database() AS database_name,
                    current_user AS database_user
            """)

            return cursor.fetchone()


# --------------------------------------------------
# MAIN
# --------------------------------------------------

if __name__ == "__main__":

    print("Testing ARXPSI application connection...")

    try:
        result = test_neon_connection()

        print("Application connection successful!")
        print("Database:", result["database_name"])
        print("Database user:", result["database_user"])

    except Exception as error:
        print("Application connection failed:", error)
