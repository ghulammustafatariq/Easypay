"""
app/core/config.py — EasyPay v3.0 Settings

Critical Points observed:
  Point 2 — async_database_url replaces postgresql:// → postgresql+asyncpg://
  Point 7 — FCM JSON parsed via json.loads()
"""
import json
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_URL: str = ""

    # ── Security ──────────────────────────────────────────────────────────────
    SECRET_KEY: str = ""
    ENCRYPTION_KEY: str = ""
    ADMIN_SECRET_HEADER: str = ""

    # ── JWT ───────────────────────────────────────────────────────────────────
    JWT_EXPIRY_HOURS: int = 24
    ADMIN_JWT_EXPIRY_HOURS: int = 2       # Rule 17: admin JWT is 2 h, not 24 h
    REFRESH_TOKEN_EXPIRY_DAYS: int = 7

    # ── OTP & Pending Transactions ────────────────────────────────────────────
    OTP_EXPIRY_MINUTES: int = 5
    PENDING_TX_TOKEN_EXPIRY_SECONDS: int = 60   # Rule 12 / Point 8: 60-second window

    # ── Admin Seed ────────────────────────────────────────────────────────────
    ADMIN_PHONE: str = ""
    ADMIN_PASSWORD: str = ""
    ADMIN_EMAIL: str = ""

    # ── Twilio ────────────────────────────────────────────────────────────────
    TWILIO_ACCOUNT_SID: str = ""
    TWILIO_AUTH_TOKEN: str = ""
    TWILIO_PHONE_NUMBER: str = ""

    # ── Cloudinary ────────────────────────────────────────────────────────────
    CLOUDINARY_CLOUD_NAME: str = ""
    CLOUDINARY_API_KEY: str = ""
    CLOUDINARY_API_SECRET: str = ""

    # ── Firebase FCM ──────────────────────────────────────────────────────────
    FCM_PROJECT_ID: str = ""
    FCM_SERVICE_ACCOUNT_JSON: str = "{}"   # single-line JSON string (Point 7)

    # ── DeepSeek AI ───────────────────────────────────────────────────────────
    DEEPSEEK_API_KEY: str = ""
    DEEPSEEK_BASE_URL: str = "https://api.deepseek.com"

    # ── Google Gemini (Vision OCR) ────────────────────────────────────────────
    GEMINI_API_KEY: str = ""

    # ── Face++ (Liveness / Face Compare) ─────────────────────────────────────
    FACEPLUSPLUS_API_KEY: str = ""
    FACEPLUSPLUS_API_SECRET: str = ""
    FACEPLUSPLUS_BASE_URL: str = "https://api-us.faceplusplus.com"

    # ── Business Verification Thresholds (Rule 14 / Point 14) ────────────────
    BUSINESS_AI_AUTO_APPROVE_THRESHOLD: float = 0.85
    BUSINESS_AI_MANUAL_REVIEW_THRESHOLD: float = 0.60

    # ── Fraud Detection Thresholds (Point 19 / v3) ───────────────────────────
    FRAUD_HIGH_TX_AMOUNT: float = 80000.0
    FRAUD_VELOCITY_COUNT: int = 5
    FRAUD_VELOCITY_MINUTES: int = 10
    FRAUD_NEW_ACCOUNT_HOURS: int = 24
    FRAUD_NEW_ACCOUNT_AMOUNT: float = 10000.0

    # ── App ───────────────────────────────────────────────────────────────────
    ENVIRONMENT: str = "development"
    ALLOWED_ORIGINS: str = "*"

    # ─────────────────────────────────────────────────────────────────────────
    # CRITICAL POINT 2 — Railway sets postgresql://, asyncpg requires
    # postgresql+asyncpg://. Also handle Heroku-style postgres:// shorthand.
    # ─────────────────────────────────────────────────────────────────────────
    @property
    def async_database_url(self) -> str:
        url = self.DATABASE_URL
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql+asyncpg://", 1)
        elif url.startswith("postgresql://"):
            url = url.replace("postgresql://", "postgresql+asyncpg://", 1)
        return url

    # CRITICAL POINT 7 — parse FCM JSON at runtime, never split across env vars
    @property
    def fcm_service_account(self) -> dict:
        return json.loads(self.FCM_SERVICE_ACCOUNT_JSON)

    model_config = {"env_file": ".env", "case_sensitive": True}


settings = Settings()
