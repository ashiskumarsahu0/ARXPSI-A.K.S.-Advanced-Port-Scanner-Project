
import bcrypt


def hash_password(password: str) -> str:
    """Generate a salted bcrypt password hash."""

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not password:
        raise ValueError("Password cannot be empty.")

    password_bytes = password.encode("utf-8")

    if len(password_bytes) > 72:
        raise ValueError("Password exceeds bcrypt's 72-byte limit.")

    hashed = bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt(rounds=12)
    )

    return hashed.decode("utf-8")


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored bcrypt hash."""

    if not isinstance(password, str):
        return False

    if not isinstance(stored_hash, str):
        return False

    if not password or not stored_hash:
        return False

    password_bytes = password.encode("utf-8")

    if len(password_bytes) > 72:
        return False

    try:
        return bcrypt.checkpw(
            password_bytes,
            stored_hash.encode("utf-8")
        )
    except (ValueError, TypeError):
        return False


import re

def validate_password_strength(password: str) -> tuple[bool, str]:
    if not password:
        return False, "Password cannot be empty."

    if len(password) < 6:
        return False, "Password must contain at least 6 characters."

    if len(password.encode("utf-8")) > 72:
        return False, "Password cannot exceed 72 bytes."

    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one capital letter."

    if not re.search(r"[@$!_]", password):
        return False, "Password must contain at least one allowed special character (@, $, !, _)."

    if not re.fullmatch(r"[A-Za-z0-9@$!_]+", password):
        return False, "Only letters, numbers and @, $, !, _ special characters are allowed."

    return True, "Password is valid."