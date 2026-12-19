
"""
ARXPSI Authentication API
FastAPI application entry point.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from api.routes.auth_routes import router as auth_router


APP_NAME = "ARXPSI Authentication API"
APP_VERSION = "1.0.0"


app = FastAPI(
    title=APP_NAME,
    description=(
        "Authentication and access-control API "
        "for the ARXPSI cybersecurity platform."
    ),
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc"
)


# ============================================================
# CORS CONFIGURATION
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501"
    ],
    allow_credentials=True,
    allow_methods=[
        "GET",
        "POST",
        "OPTIONS"
    ],
    allow_headers=[
        "Authorization",
        "Content-Type"
    ]
)


# ============================================================
# AUTHENTICATION ROUTES
# ============================================================

app.include_router(auth_router)


# ============================================================
# ROOT ENDPOINT
# ============================================================

@app.get("/", tags=["System"])
def root():

    return {
        "application": "ARXPSI",
        "service": APP_NAME,
        "version": APP_VERSION,
        "status": "running"
    }


# ============================================================
# HEALTH CHECK
# ============================================================

@app.get("/health", tags=["System"])
def health_check():

    return {
        "status": "healthy",
        "service": APP_NAME,
        "version": APP_VERSION
    }


# ============================================================
# API INFORMATION
# ============================================================

@app.get("/api/info", tags=["System"])
def api_information():

    return {
        "application": "ARXPSI",
        "api_version": APP_VERSION,
        "authentication": "JWT",
        "database": "Neon PostgreSQL",
        "documentation": "/docs"
    }
