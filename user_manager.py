
import json
import re

from psycopg.errors import UniqueViolation

from database.neon_connection import (
    get_neon_connection,
    get_neon_admin_connection,
)

from security.auth import (
    hash_password,
    verify_password,
    validate_password_strength,
)


VALID_ROLES = {"ADMIN", "ANALYST", "VIEWER"}


# ==================================================
# DATABASE INITIALIZATION
# OWNER CONNECTION: schema changes only
# ==================================================

def initialize_auth_database():
    """Initialize ARXPSI authentication tables in Neon."""

    with get_neon_admin_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    username VARCHAR(50) UNIQUE NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'VIEWER'
                        CHECK (role IN ('ADMIN', 'ANALYST', 'VIEWER')),
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    last_login TIMESTAMPTZ
                )
            """)

            cursor.execute("""
                ALTER TABLE users
                ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ
                DEFAULT NOW()
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_activity_logs (
                    log_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                    actor_user_id BIGINT REFERENCES users(user_id)
                        ON DELETE SET NULL,
                    action VARCHAR(100) NOT NULL,
                    details JSONB NOT NULL DEFAULT '{}'::jsonb,
                    ip_address INET,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_users_role
                ON users(role)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_activity_user
                ON user_activity_logs(actor_user_id)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_activity_created
                ON user_activity_logs(created_at DESC)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_activity_action
                ON user_activity_logs(action)
            """)

    return True


# ==================================================
# USERNAME VALIDATION
# ==================================================

def validate_username(username):

    if not isinstance(username, str):
        raise ValueError("Username must be a string.")

    username = username.strip()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
        raise ValueError(
            "Username must be 3-32 characters and use "
            "letters, numbers, dot, underscore or hyphen."
        )

    return username


# ==================================================
# ACTIVITY LOGGING
# APPLICATION CONNECTION
# ==================================================

def audit_event(username, event, details="", ip_address=None):
    """
    Record user activity in Neon PostgreSQL.

    Never store passwords, password hashes, tokens,
    or database credentials in activity details.
    """

    actor_user_id = None

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            if username:
                cursor.execute("""
                    SELECT user_id
                    FROM users
                    WHERE LOWER(username) = LOWER(%s)
                """, (username.strip(),))

                user_row = cursor.fetchone()

                if user_row:
                    actor_user_id = user_row["user_id"]

            cursor.execute("""
                INSERT INTO user_activity_logs (
                    actor_user_id,
                    action,
                    details,
                    ip_address
                )
                VALUES (%s, %s, %s::jsonb, %s)
            """, (
                actor_user_id,
                str(event),
                json.dumps({"message": str(details)}),
                ip_address
            ))

    return True


# ==================================================
# CREATE USER
# APPLICATION CONNECTION
# ==================================================

def create_user(username, password, role="VIEWER"):

    username = validate_username(username)
    role = str(role).upper()

    if role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    valid, message = validate_password_strength(password)

    if not valid:
        raise ValueError(message)

    password_hash = hash_password(password)

    try:
        with get_neon_connection() as connection:
            with connection.cursor() as cursor:

                cursor.execute("""
                    INSERT INTO users (
                        username,
                        password_hash,
                        role,
                        is_active
                    )
                    VALUES (%s, %s, %s, TRUE)
                    RETURNING user_id
                """, (
                    username,
                    password_hash,
                    role
                ))

                row = cursor.fetchone()
                user_id = row["user_id"]

        audit_event(
            username,
            "USER_CREATED",
            f"Account created with role {role}"
        )

        return user_id

    except UniqueViolation as error:
        raise ValueError(
            "Username already exists."
        ) from error


# ==================================================
# GET USER
# APPLICATION CONNECTION
# ==================================================

def get_user(username):

    if not isinstance(username, str):
        return None

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                SELECT
                    user_id AS id,
                    username,
                    role,
                    is_active,
                    created_at,
                    updated_at,
                    last_login
                FROM users
                WHERE LOWER(username) = LOWER(%s)
            """, (username.strip(),))

            row = cursor.fetchone()

    return dict(row) if row else None


# ==================================================
# AUTHENTICATE USER
# APPLICATION CONNECTION
# ==================================================

def authenticate_user(username, password, ip_address=None):

    if not isinstance(username, str):
        return None

    if not isinstance(password, str):
        return None

    username = username.strip()

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                SELECT
                    user_id,
                    username,
                    password_hash,
                    role,
                    is_active
                FROM users
                WHERE LOWER(username) = LOWER(%s)
            """, (username,))

            row = cursor.fetchone()

    if row is None:
        audit_event(
            None,
            "LOGIN_FAILED",
            "Unknown username",
            ip_address
        )
        return None

    if not row["is_active"]:
        audit_event(
            username,
            "LOGIN_FAILED",
            "Account disabled",
            ip_address
        )
        return None

    if not verify_password(password, row["password_hash"]):
        audit_event(
            username,
            "LOGIN_FAILED",
            "Invalid credentials",
            ip_address
        )
        return None

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                UPDATE users
                SET last_login = NOW(),
                    updated_at = NOW()
                WHERE user_id = %s
            """, (row["user_id"],))

    audit_event(
        username,
        "LOGIN_SUCCESS",
        "Login successful",
        ip_address
    )

    return {
        "id": row["user_id"],
        "username": row["username"],
        "role": row["role"]
    }


# ==================================================
# CHANGE PASSWORD
# APPLICATION CONNECTION
# ==================================================

def change_password(username, current_password, new_password):

    if not isinstance(username, str):
        raise ValueError("Invalid username.")

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                SELECT user_id, password_hash
                FROM users
                WHERE LOWER(username) = LOWER(%s)
                  AND is_active = TRUE
            """, (username.strip(),))

            user = cursor.fetchone()

    if user is None:
        raise ValueError("User not found or inactive.")

    if not verify_password(
        current_password,
        user["password_hash"]
    ):
        raise ValueError("Current password is incorrect.")

    valid, message = validate_password_strength(new_password)

    if not valid:
        raise ValueError(message)

    new_hash = hash_password(new_password)

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                UPDATE users
                SET password_hash = %s,
                    updated_at = NOW()
                WHERE user_id = %s
            """, (
                new_hash,
                user["user_id"]
            ))

    audit_event(username, "PASSWORD_CHANGED")

    return True


# ==================================================
# ACTIVATE / DEACTIVATE USER
# APPLICATION CONNECTION
# ==================================================

def set_user_active(username, is_active):

    if not isinstance(is_active, bool):
        raise ValueError("is_active must be True or False.")

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Invalid username.")

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                UPDATE users
                SET is_active = %s,
                    updated_at = NOW()
                WHERE LOWER(username) = LOWER(%s)
                RETURNING user_id
            """, (
                is_active,
                username.strip()
            ))

            row = cursor.fetchone()

    if row is None:
        raise ValueError("User not found.")

    audit_event(
        username,
        "ACCOUNT_ACTIVATED" if is_active else "ACCOUNT_DISABLED",
        "Account status changed"
    )

    return True


# ==================================================
# LIST USERS
# APPLICATION CONNECTION
# ==================================================

def list_users():

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                SELECT
                    user_id AS id,
                    username,
                    role,
                    is_active,
                    created_at,
                    updated_at,
                    last_login
                FROM users
                ORDER BY user_id
            """)

            rows = cursor.fetchall()

    return [dict(row) for row in rows]


# ==================================================
# ADMIN ACTIVITY MONITORING
# APPLICATION CONNECTION
# ==================================================

def get_audit_logs(limit=100):

    limit = max(1, min(int(limit), 1000))

    with get_neon_connection() as connection:
        with connection.cursor() as cursor:

            cursor.execute("""
                SELECT
                    l.log_id AS id,
                    u.username,
                    l.action AS event,
                    l.created_at AS timestamp,
                    l.details,
                    l.ip_address
                FROM user_activity_logs AS l
                LEFT JOIN users AS u
                    ON l.actor_user_id = u.user_id
                ORDER BY l.log_id DESC
                LIMIT %s
            """, (limit,))

            rows = cursor.fetchall()

    return [dict(row) for row in rows]


# ==================================================
# LOGOUT
# APPLICATION CONNECTION
# ==================================================

def logout_user(username, ip_address=None):

    if not isinstance(username, str) or not username.strip():
        raise ValueError("Invalid username.")

    audit_event(
        username,
        "LOGOUT",
        "User logged out",
        ip_address
    )

    return True
