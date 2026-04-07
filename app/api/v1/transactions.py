"""
app/api/v1/transactions.py — EasyPay v3.0 Transaction Endpoints

Rules Enforced:
  Rule  5 — ACID transfers: enforced in transaction_service (with_for_update).
  Rule  6 — Balance never goes below 0.00 (enforced in service + DB constraint).
  Rule  9 — ALL routes require JWT (Depends(get_current_user)).
  Rule 10 — All domain errors (InsufficientBalanceError, DailyLimitExceededError,
             PINInvalidError, etc.) bubble up as EasyPayException and are caught
             by the global handler in main.py — no try/except needed here.
"""
from fastapi import APIRouter, Depends, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_current_user, get_db
from app.models.database import User
from app.schemas.base import success_response
from app.schemas.transactions import (
    BiometricConfirmRequest,
    PendingTransactionResponse,
    SendMoneyRequest,
    TransactionResponse,
)
from app.services import transaction_service

router = APIRouter(prefix="/transactions", tags=["Transactions"])


# ══════════════════════════════════════════════════════════════════════════════
# POST /transactions/send
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/send", status_code=status.HTTP_200_OK, response_model=dict)
async def send_money(
    data: SendMoneyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Initiate a P2P money transfer to another EasyPay user.

    Auth options (supply exactly one):
      - **pin**: 4-digit transaction PIN (Bcrypt verified).
      - **biometric_token**: pass `"local_device_success"` for hardware
        biometric mock from the mobile device.

    The transfer is ACID-compliant:
      - Both wallet rows are locked with `SELECT ... FOR UPDATE`.
      - Balance is never allowed to go below PKR 0.00.
      - Daily tier limits are enforced before any funds move.
      - A completed `Transaction` record is returned immediately.

    Possible error codes:
      - `WALLET_INSUFFICIENT_BALANCE` (400)
      - `WALLET_DAILY_LIMIT_EXCEEDED` (400)
      - `PIN_INVALID` (400)
      - `WALLET_FROZEN` (403)
      - `USER_NOT_FOUND` (404)
      - `SELF_TRANSFER_NOT_ALLOWED` (400)
    """
    tx = await transaction_service.send_money(db, current_user.id, data)

    # Biometric pending path — amount >= PKR 1,000 returns a pending token
    # instead of a completed Transaction object.
    if isinstance(tx, dict) and tx.get("pending_tx_token"):
        return success_response(
            message="Biometric confirmation required.",
            data=PendingTransactionResponse(**tx).model_dump(),
        )

    return success_response(
        message="Transfer completed successfully.",
        data=TransactionResponse.model_validate(tx).model_dump(),
    )


# ══════════════════════════════════════════════════════════════════════════════
# POST /transactions/confirm-biometric
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/confirm-biometric", status_code=status.HTTP_200_OK, response_model=dict)
async def confirm_biometric(
    data: BiometricConfirmRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Confirm a pending biometric transaction using the token returned by /send.

    The token is a short-lived JWT (5 min) containing the frozen transfer intent.
    After successful biometric confirmation on the device, the mobile client
    calls this endpoint to execute the actual transfer.

    Possible error codes:
      - `BIOMETRIC_TOKEN_EXPIRED` (401)
      - `WALLET_INSUFFICIENT_BALANCE` (400)
      - `WALLET_FROZEN` (403)
      - `USER_NOT_FOUND` (404)
    """
    tx = await transaction_service.confirm_biometric_transaction(
        db, current_user.id, data.pending_tx_token
    )
    return success_response(
        message="Transfer completed successfully.",
        data=TransactionResponse.model_validate(tx).model_dump(),
    )
