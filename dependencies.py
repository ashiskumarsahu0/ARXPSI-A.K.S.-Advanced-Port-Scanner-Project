
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt  # pyright: ignore[reportMissingModuleSource]
from fastapi import Depends, HTTPException, status  # pyright: ignore[reportMissingImports]
from fastapi.security import OAuth2PasswordBearer  # pyright: ignore[reportMissingImports]

from api.config import (
    JWT_SECRET_KEY,
    JWT_ALGORITHM,
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
)

from security.user_manager import get_user


# --------------------------------------------------
# OAUTH2 CONFIGURATION
# --------------------------------------------------

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/auth/login"
)


# --------------------------------------------------
# CREATE JWT ACCESS TOKEN
# --------------------------------------------------

def create_access_token(username: str):

    expires_at = datetime.now(timezone.utc) + timedelta(
        minutes=JWT_ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": username,
        "exp": expires_at,
        "iat": datetime.now(timezone.utc),
    }

    token = jwt.encode(
        payload,
        JWT_SECRET_KEY,
        algorithm=JWT_ALGORITHM
    )

    return token


# --------------------------------------------------
# GET CURRENT AUTHENTICATED USER
# --------------------------------------------------

def get_current_user(
    token: str = Depends(oauth2_scheme)
):

    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        username = payload.get("sub")

        if not username:
            raise credentials_error

    except JWTError:
        raise credentials_error

    # Fetch the current account from Neon.
    # Do not trust a role stored only inside the JWT.

    user = get_user(username)

    if not user or not user["is_active"]:
        raise credentials_error

    return user


# --------------------------------------------------
# ROLE-BASED ACCESS CONTROL
# --------------------------------------------------

def require_roles(*allowed_roles):

    normalized_roles = {
        role.upper() for role in allowed_roles
    }

    def role_checker(
        current_user: dict = Depends(get_current_user)
    ):

        user_role = current_user["role"].upper()

        if user_role not in normalized_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource."
            )

        return current_user

    return role_checker


# --------------------------------------------------
# ROLE DEPENDENCIES
# --------------------------------------------------

require_admin = require_roles("ADMIN")

require_analyst = require_roles(
    "ADMIN",
    "ANALYST"
)

require_viewer = require_roles(
    "ADMIN",
    "ANALYST",
    "VIEWER"
)
