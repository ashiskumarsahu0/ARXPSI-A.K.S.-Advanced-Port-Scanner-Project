
from pathlib import Path

from dotenv import dotenv_values


# Project root directory
BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables
ENV_FILE = BASE_DIR / ".env"
ENV = dotenv_values(ENV_FILE)


# JWT configuration
JWT_SECRET_KEY = ENV.get("JWT_SECRET_KEY")
JWT_ALGORITHM = ENV.get("JWT_ALGORITHM", "HS256")

JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(
    ENV.get("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")
)


# Validate configuration
if not JWT_SECRET_KEY:
    raise RuntimeError(
        "JWT_SECRET_KEY is missing from the project .env file."
    )

if JWT_ALGORITHM != "HS256":
    raise RuntimeError("Unsupported JWT algorithm.")

if JWT_ACCESS_TOKEN_EXPIRE_MINUTES <= 0:
    raise RuntimeError("JWT expiry must be greater than zero.")
