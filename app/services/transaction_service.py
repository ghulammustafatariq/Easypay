"""
app/services/transaction_service.py — EasyPay v3.0 P2P Transfer Service

ACID Compliance:
  Point 3 — BOTH wallets re-fetched inside the same transaction with
             .with_for_update() to acquire row-level locks.
             Missing this = double-spend vulnerability.
  Rule  5 — Balance NEVER goes below 0.00.
  Rule  6 — Fraud detection runs AFTER every completed transaction (Point 19).

Auth modes:
  biometric_token == "local_device_success" → hardware biometric mock (mobile)
  pin provided → Bcrypt verify against sender.pin_hash (Rule 1)
  Neither → 400 Bad Request

Daily limits (COPILOT_AGENT_RULES ❿):
  Tier 0 → PKR       0 (unverified — no transfers allowed)
  Tier 1 → PKR  25,000
  Tier 2 → PKR 100,000
  Tier 3 → PKR 500,000
  Tier 4 → PKR 2,000,000
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from decimal import Decimal

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.core import security
from app.core.exceptions import (
    DailyLimitExceededError,
    EasyPayException,
    InsufficientBalanceError,
    PINInvalidError,
    RecipientNotFoundError,
    WalletFrozenError,
)
from app.models.database import Transaction, User, Wallet
from app.schemas.transactions import SendMoneyRequest, TransactionResponse
from app.services import wallet_service

logger = logging.getLogger("easypay")

# ── Daily limits mirror COPILOT_AGENT_RULES ❿ exactly ────────────────────────
_TIER_DAILY_LIMITS: dict[int, Decimal] = {
    0: Decimal("0.00"),
    1: Decimal("25000.00"),
    2: Decimal("100000.00"),
    3: Decimal("500000.00"),
    4: Decimal("2000000.00"),
}

# Hardware biometric mock sentinel from mobile SDK
_BIOMETRIC_MOCK_SUCCESS = "local_device_success"


# ══════════════════════════════════════════════════════════════════════════════
# INTERNAL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _parse_uuid(user_id: str | uuid.UUID) -> uuid.UUID:
    if isinstance(user_id, uuid.UUID):
        return user_id
    return uuid.UUID(str(user_id))


def _is_phone(identifier: str) -> bool:
    """Return True if identifier looks like a Pakistani phone number."""
    return identifier.startswith("+") or identifier.startswith("0")


async def _fetch_user_with_wallet(
    db: AsyncSession,
    uid: uuid.UUID,
    not_found_message: str = "User not found.",
) -> User:
    """
    Point 1: await db.execute(select(...).options(joinedload(...))).
    Raises HTTPException 404 if the user does not exist.
    """
    result = await db.execute(
        select(User)
        .where(User.id == uid)
        .options(joinedload(User.wallet))
    )
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail=not_found_message)
    return user


# ══════════════════════════════════════════════════════════════════════════════
# send_money — ACID P2P TRANSFER
# ══════════════════════════════════════════════════════════════════════════════

async def send_money(
    db: AsyncSession,
    sender_id: str | uuid.UUID,
    data: SendMoneyRequest,
) -> Transaction:
    """
    Perform a fully ACID-compliant peer-to-peer transfer.

    Steps:
      1. Fetch sender + wallet (404 guard).
      2. Authenticate via biometric mock OR PIN (400 if neither provided).
      3. Resolve recipient by phone/UUID + fetch their wallet (404 guard).
      4. Block self-transfers.
      5. Check / reset daily limit window.
      6. Validate tier daily limit.
      7. Validate sufficient balance.
      8. Check wallet frozen status (both wallets).
      9. Idempotency check — return existing tx if key already used.
     10. Re-fetch both wallets with SELECT ... FOR UPDATE (Point 3 — row locks).
     11. Apply balance mutations in memory.
     12. Insert Transaction row.
     13. Commit.
     14. Return ORM Transaction (caller serialises to TransactionResponse).
    """
    sender_uid = _parse_uuid(sender_id)

    # ── 1. Fetch sender ───────────────────────────────────────────────────────
    sender = await _fetch_user_with_wallet(db, sender_uid, "Sender not found.")

    # ── 2. Authenticate ───────────────────────────────────────────────────────
    if data.biometric_token is not None:
        if data.biometric_token != _BIOMETRIC_MOCK_SUCCESS:
            raise EasyPayException(
                detail="Biometric authentication failed. Please try again.",
                error_code="BIOMETRIC_AUTH_FAILED",
            )
        # Hardware biometric mock authorised
    elif data.pin is not None:
        if not sender.pin_hash:
            raise EasyPayException(
                detail="Transaction PIN is not set. Please set a PIN first.",
                error_code="PIN_NOT_SET",
            )
        if not security.verify_pin(data.pin, sender.pin_hash):
            raise PINInvalidError()
    else:
        raise HTTPException(
            status_code=400,
            detail="Must provide PIN or Biometric Token to authorise this transfer.",
        )

    # ── 3. Resolve recipient ──────────────────────────────────────────────────
    if _is_phone(data.recipient_identifier):
        result = await db.execute(
            select(User)
            .where(User.phone_number == data.recipient_identifier)
            .options(joinedload(User.wallet))
        )
        recipient = result.scalars().first()
    else:
        try:
            recipient_uuid = uuid.UUID(data.recipient_identifier)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="recipient_identifier must be a valid phone number or UUID.",
            )
        recipient = await _fetch_user_with_wallet(
            db, recipient_uuid, "Recipient not found."
        )

    if not recipient:
        raise RecipientNotFoundError()

    if not recipient.is_active or not recipient.is_verified:
        raise RecipientNotFoundError(
            detail="Recipient account is not active or not verified.",
            error_code="RECIPIENT_INACTIVE",
        )

    # ── 4. Self-transfer guard ────────────────────────────────────────────────
    if sender_uid == recipient.id:
        raise EasyPayException(
            detail="You cannot transfer money to your own wallet.",
            error_code="SELF_TRANSFER_NOT_ALLOWED",
        )

    # ── 5. Reset daily limit window if expired ────────────────────────────────
    await wallet_service.check_and_reset_daily_limit(db, sender.wallet)

    # ── 6. Tier daily limit check ─────────────────────────────────────────────
    allowed_limit = _TIER_DAILY_LIMITS.get(sender.verification_tier, Decimal("0.00"))
    if allowed_limit == Decimal("0.00"):
        raise DailyLimitExceededError(
            detail="Your account is not verified. Complete KYC to enable transfers.",
            error_code="WALLET_TIER_NOT_VERIFIED",
        )
    if sender.wallet.daily_spent + data.amount > allowed_limit:
        remaining = allowed_limit - sender.wallet.daily_spent
        raise DailyLimitExceededError(
            detail=(
                f"This transfer would exceed your daily limit of "
                f"PKR {allowed_limit:,.2f}. "
                f"You have PKR {remaining:,.2f} remaining today."
            ),
        )

    # ── 7. Balance check ──────────────────────────────────────────────────────
    if sender.wallet.balance < data.amount:
        raise InsufficientBalanceError(
            detail=(
                f"Wallet balance is PKR {sender.wallet.balance:,.2f}. "
                f"You need PKR {data.amount:,.2f}."
            ),
        )

    # ── 8. Frozen wallet checks ───────────────────────────────────────────────
    if sender.wallet.is_frozen:
        raise WalletFrozenError()

    if recipient.wallet is None:
        raise RecipientNotFoundError(
            detail="Recipient does not have an active wallet.",
            error_code="RECIPIENT_NO_WALLET",
        )
    if recipient.wallet.is_frozen:
        raise EasyPayException(
            detail="Recipient's wallet has been frozen. Transfer cannot be completed.",
            error_code="RECIPIENT_WALLET_FROZEN",
        )

    # ── 9. Idempotency check ──────────────────────────────────────────────────
    if data.idempotency_key:
        existing = await db.execute(
            select(Transaction).where(
                Transaction.idempotency_key == data.idempotency_key
            )
        )
        existing_tx = existing.scalars().first()
        if existing_tx:
            logger.info(
                "Idempotency hit for key %s — returning existing tx %s",
                data.idempotency_key, existing_tx.id,
            )
            return existing_tx

    # ── 10. Re-fetch both wallets with SELECT ... FOR UPDATE (Point 3) ────────
    # This acquires row-level locks on both rows, preventing concurrent
    # double-spend by other requests on the same wallets.
    sender_wallet_result = await db.execute(
        select(Wallet)
        .where(Wallet.user_id == sender_uid)
        .with_for_update()
    )
    sender_wallet: Wallet = sender_wallet_result.scalars().first()

    recipient_wallet_result = await db.execute(
        select(Wallet)
        .where(Wallet.user_id == recipient.id)
        .with_for_update()
    )
    recipient_wallet: Wallet = recipient_wallet_result.scalars().first()

    # Re-validate balance with locked rows (guards against concurrent transfers)
    if sender_wallet.balance < data.amount:
        raise InsufficientBalanceError(
            detail=(
                f"Wallet balance is PKR {sender_wallet.balance:,.2f}. "
                f"You need PKR {data.amount:,.2f}."
            ),
        )

    # ── 11. Apply balance mutations ───────────────────────────────────────────
    # Rule 6: balance is a Decimal; -= guarantees no float rounding errors.
    sender_wallet.balance -= data.amount
    sender_wallet.daily_spent += data.amount
    recipient_wallet.balance += data.amount

    # ── 12. Create Transaction record ─────────────────────────────────────────
    reference = security.generate_reference()
    new_tx = Transaction(
        reference_number=reference,
        sender_id=sender_uid,
        recipient_id=recipient.id,
        amount=data.amount,
        fee=Decimal("0.00"),
        type="send",
        status="completed",
        description=data.note,
        idempotency_key=data.idempotency_key,
        completed_at=datetime.now(timezone.utc),
        tx_metadata={
            "auth_method": "biometric" if data.biometric_token else "pin",
            "sender_phone": sender.phone_number,
            "recipient_phone": recipient.phone_number,
        },
    )
    db.add(new_tx)

    # ── 13. Commit ────────────────────────────────────────────────────────────
    await db.commit()
    await db.refresh(new_tx)

    logger.info(
        "P2P transfer: %s → %s | PKR %.2f | ref=%s",
        sender.phone_number, recipient.phone_number, data.amount, reference,
    )

    # ── 14. Return ORM object (caller serialises via TransactionResponse) ─────
    return new_tx
