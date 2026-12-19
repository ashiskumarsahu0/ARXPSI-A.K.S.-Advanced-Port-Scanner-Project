from pathlib import Path
from importlib import import_module
import os

psycopg = import_module("psycopg")

BASE_DIR = Path(__file__).resolve().parent.parent
ENV = {}
env_file = BASE_DIR / ".env"
if env_file.is_file():
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            ENV[key.strip()] = value.strip().strip("\"'")
ENV.update(os.environ)

DATABASE_URL = ENV.get("ARXPSI_APP_DATABASE_URL")


def test_connection():
    if not DATABASE_URL:
        raise RuntimeError(
            "ARXPSI_APP_DATABASE_URL is missing from .env"
        )

    with psycopg.connect(
        DATABASE_URL,
        connect_timeout=10
    ) as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                SELECT current_database(), current_user
            """)
            result = cursor.fetchone()

            print("Connection successful!")
            print("Database:", result[0])
            print("User:", result[1])


if __name__ == "__main__":
    test_connection()