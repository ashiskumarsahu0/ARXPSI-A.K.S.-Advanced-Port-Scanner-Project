
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm

from api.dependencies import (
    create_access_token,
    get_current_user,
)

from api.config import JWT_ACCESS_TOKEN_EXPIRE_MINUTES

from api.schemas import (
    TokenResponse,
    UserResponse,
    MessageResponse,
)

from security.user_manager import (
    authenticate_user,
    logout_user,
)


router = APIRouter(
    prefix="/api/auth",
    tags=["Authentication"]
)


def get_client_ip(request: Request):
    """Get the direct client IP address."""
    if request.client:
        return request.client.host
    return None


# --------------------------------------------------
# LOGIN
# --------------------------------------------------

@router.post(
    "/login",
    response_model=TokenResponse
)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends()
):
    client_ip = get_client_ip(request)

    user = authenticate_user(
        username=form_data.username,
        password=form_data.password,
        ip_address=client_ip
    )

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        username=user["username"]
    )

    return TokenResponse(
        access_token=access_token,
        token_type="bearer",
        expires_in=JWT_ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )


# --------------------------------------------------
# CURRENT USER
# --------------------------------------------------

@router.get(
    "/me",
    response_model=UserResponse
)
def current_user(
    user: dict = Depends(get_current_user)
):
    return UserResponse(
        id=user["id"],
        username=user["username"],
        role=user["role"]
    )


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@router.post(
    "/logout",
    response_model=MessageResponse
)
def logout(
    request: Request,
    user: dict = Depends(get_current_user)
):
    logout_user(
        username=user["username"],
        ip_address=get_client_ip(request)
    )

    return MessageResponse(
        message=(
            "Logout event recorded. Discard the access token "
            "on the client."
        )
    )
