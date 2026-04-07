"""
app/api/v1/router.py — EasyPay v3.0 Main v1 API Router

All feature routers are included here with their sub-prefixes.
The combined api_router is mounted at /api/v1 in main.py.

Routers are imported as they are created across prompts B07–B12.
Commented-out lines will be uncommented when the corresponding module is built.
"""
from fastapi import APIRouter

from app.api.v1 import auth, business, kyc, notifications, transactions, users, wallets

api_router = APIRouter(prefix="/api/v1")

# ── Auth (B07) ────────────────────────────────────────────────────────────────
api_router.include_router(auth.router)

# ── Users (B08) ───────────────────────────────────────────────────────────────
api_router.include_router(users.router)

# ── Wallets (B08) ─────────────────────────────────────────────────────────────
api_router.include_router(wallets.router)

# ── KYC & Biometrics (B11) ───────────────────────────────────────────────────
api_router.include_router(kyc.router)

# ── Transactions (B13) ───────────────────────────────────────────────────────
api_router.include_router(transactions.router)

# ── Business Verification (B12) ──────────────────────────────────────────────
api_router.include_router(business.router)

# ── Notifications (B13) ───────────────────────────────────────────────────────
api_router.include_router(notifications.router)

# ── Remaining routers — uncomment as each module is built ────────────────────
# from app.api.v1 import banking
# from app.api.v1 import ai
# from app.api.v1 import admin
# api_router.include_router(banking.router)
# api_router.include_router(ai.router)
# api_router.include_router(admin.router)
