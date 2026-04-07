"""
main.py — EasyPay v3.0 Application Entry Point

Responsibilities:
  - FastAPI app initialisation with CORS + SlowAPI rate limiting
  - Cloudinary configuration
  - Global exception handlers → standardised error_response envelopes
  - GET /health endpoint
  - Lifespan: seeds admin superuser on startup (Critical Point 17)
    - Checks ADMIN_PHONE existence first to prevent duplicates
    - Password is Bcrypt-hashed (cost=12) — never plaintext (Rule 1)
"""
import logging
import secrets
import time
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import cloudinary
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from passlib.context import CryptContext
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.config import settings
from app.core.exceptions import EasyPayException
from app.schemas.base import error_response, success_response

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
)
logger = logging.getLogger("easypay")

# ─────────────────────────────────────────────────────────────────────────────
# Password context — Bcrypt cost=12 (Rule 1)
# ─────────────────────────────────────────────────────────────────────────────
_pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto", bcrypt__rounds=12)

# ─────────────────────────────────────────────────────────────────────────────
# Cloudinary configuration
# ─────────────────────────────────────────────────────────────────────────────
cloudinary.config(
    cloud_name=settings.CLOUDINARY_CLOUD_NAME,
    api_key=settings.CLOUDINARY_API_KEY,
    api_secret=settings.CLOUDINARY_API_SECRET,
    secure=True,
)


# ─────────────────────────────────────────────────────────────────────────────
# Admin superuser seeding  (Critical Point 17)
# ─────────────────────────────────────────────────────────────────────────────
async def _seed_admin(db: AsyncSession) -> None:
    """
    Create the admin superuser from .env if it does not already exist.

    Rules enforced:
      - Check by ADMIN_PHONE before inserting (prevents duplicates).
      - Password is Bcrypt-hashed (bcrypt__rounds=12).
      - Never created via /auth/register — seeded here only.
      - Admin wallet initialised with PKR 0.00 balance.
    """
    if not settings.ADMIN_PHONE or not settings.ADMIN_PASSWORD or not settings.ADMIN_EMAIL:
        logger.warning(
            "Startup: ADMIN_PHONE / ADMIN_PASSWORD / ADMIN_EMAIL not configured — "
            "skipping admin seed."
        )
        return

    # Lazy import to avoid circular dependencies at module level
    from app.models.database import User, Wallet

    result = await db.execute(
        select(User).where(User.phone_number == settings.ADMIN_PHONE)
    )
    if result.scalar_one_or_none() is not None:
        logger.info("Startup: admin account already exists — seed skipped.")
        return

    admin = User(
        phone_number=settings.ADMIN_PHONE,
        email=settings.ADMIN_EMAIL,
        full_name="EasyPay Admin",
        password_hash=_pwd_context.hash(settings.ADMIN_PASSWORD),
        is_verified=True,
        is_active=True,
        is_superuser=True,
        verification_tier=4,
    )
    db.add(admin)
    await db.flush()  # populate admin.id before referencing it in Wallet

    wallet = Wallet(user_id=admin.id)
    db.add(wallet)
    await db.commit()
    logger.info("Startup: admin superuser created successfully (phone=%s).", settings.ADMIN_PHONE)


# ─────────────────────────────────────────────────────────────────────────────
# Application lifespan
# ─────────────────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialise the database engine and seed admin on startup; dispose on shutdown."""
    from app.db import base as db_module  # local import keeps circular deps clean

    if settings.async_database_url:
        db_module.init_engine(
            settings.async_database_url,
            echo=(settings.ENVIRONMENT == "development"),
        )
        try:
            async with db_module._session_factory() as db:  # type: ignore[misc]
                await _seed_admin(db)
        except Exception as exc:
            logger.warning("Startup: admin seeding skipped — %s", exc)
    else:
        logger.warning(
            "Startup: DATABASE_URL is not configured. "
            "Database features will be unavailable."
        )

    yield  # ── application runs ──────────────────────────────────────────────

    if db_module.engine:
        await db_module.engine.dispose()
        logger.info("Shutdown: database engine disposed.")


# ─────────────────────────────────────────────────────────────────────────────
# SlowAPI rate limiter
# ─────────────────────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])


# ─────────────────────────────────────────────────────────────────────────────
# FastAPI application
# ─────────────────────────────────────────────────────────────────────────────
app = FastAPI(
    title="EasyPay API",
    version="3.0.0",
    description="EasyPay v3.0 — Pakistani fintech digital wallet REST API",
    docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
    redoc_url="/redoc" if settings.ENVIRONMENT != "production" else None,
    lifespan=lifespan,
)

# Attach limiter state BEFORE adding middleware
app.state.limiter = limiter

# ─── CORS ────────────────────────────────────────────────────────────────────
_origins = (
    ["*"]
    if settings.ALLOWED_ORIGINS.strip() == "*"
    else [o.strip() for o in settings.ALLOWED_ORIGINS.split(",") if o.strip()]
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ─────────────────────────────────────────────────────────────────────────────
# Middleware — X-Request-ID + X-Process-Time
# Generates a unique request identifier and measures handler latency.
# Both values are injected as response headers for observability.
# ─────────────────────────────────────────────────────────────────────────────
@app.middleware("http")
async def _request_context_middleware(request: Request, call_next):
    request_id = f"req_{secrets.token_hex(4)}"
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time"] = f"{elapsed_ms:.2f}ms"
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Middleware — Security Headers
# Injects OWASP-recommended headers on every response.
# ─────────────────────────────────────────────────────────────────────────────
@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


# ─────────────────────────────────────────────────────────────────────────────
# Global exception handlers — all errors return the v3.0 envelope (Rule 10)
# ─────────────────────────────────────────────────────────────────────────────
@app.exception_handler(RateLimitExceeded)
async def _rate_limit_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content=error_response(
            "RATE_LIMIT_EXCEEDED",
            "Too many requests. Please slow down and try again.",
        ),
    )


@app.exception_handler(EasyPayException)
async def _easypay_exception_handler(
    request: Request, exc: EasyPayException
) -> JSONResponse:
    """Convert domain exceptions to the v3.0 error envelope (Rule 10)."""
    return JSONResponse(
        status_code=exc.status_code,
        content=error_response(exc.error_code, exc.detail),
    )


@app.exception_handler(StarletteHTTPException)
async def _http_exception_handler(
    request: Request, exc: StarletteHTTPException
) -> JSONResponse:
    # If detail is already our structured error envelope (raised by dependencies
    # or route handlers via HTTPException(detail=_err(...))), pass it through
    # unchanged to avoid double-wrapping.
    if isinstance(exc.detail, dict) and exc.detail.get("success") is False:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)

    # Map common HTTP status codes to standardised error codes
    _code_map: dict[int, str] = {
        400: "BAD_REQUEST",
        401: "AUTH_TOKEN_MISSING",
        403: "AUTH_INSUFFICIENT_PERMISSION",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
        409: "CONFLICT",
        422: "VALIDATION_ERROR",
        429: "RATE_LIMIT_EXCEEDED",
        500: "INTERNAL_SERVER_ERROR",
        503: "SERVICE_UNAVAILABLE",
    }
    code = _code_map.get(exc.status_code, f"HTTP_{exc.status_code}")
    return JSONResponse(
        status_code=exc.status_code,
        content=error_response(code, str(exc.detail)),
    )


@app.exception_handler(RequestValidationError)
async def _validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content=error_response(
            "VALIDATION_ERROR",
            "Request validation failed. Check the 'details' field for per-field errors.",
            {"errors": exc.errors()},
        ),
    )


@app.exception_handler(Exception)
async def _general_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content=error_response(
            "INTERNAL_SERVER_ERROR",
            "An unexpected error occurred. Our team has been notified.",
        ),
    )


# ─────────────────────────────────────────────────────────────────────────────
# Health check — used by Railway healthcheckPath and UptimeRobot (Point 16)
# ─────────────────────────────────────────────────────────────────────────────
@app.get("/health", tags=["Health"])
async def health_check() -> dict:
    return success_response(
        "EasyPay API is running",
        {"status": "healthy", "version": "3.0", "environment": settings.ENVIRONMENT},
    )


# ─────────────────────────────────────────────────────────────────────────────
# Router registration — add as each module is built in subsequent steps
# ─────────────────────────────────────────────────────────────────────────────
# from app.api.v1 import auth, wallet, transactions, notifications
# from app.api.v1 import kyc, business, banking, ai, users, admin
# app.include_router(auth.router,          prefix="/api/v1/auth",          tags=["Auth"])
# app.include_router(wallet.router,        prefix="/api/v1/wallet",        tags=["Wallet"])
# app.include_router(transactions.router,  prefix="/api/v1/transactions",  tags=["Transactions"])
# ... (uncomment as modules are created)
