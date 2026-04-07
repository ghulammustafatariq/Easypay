"""
app/services/fraud_service.py — EasyPay v3.0 Fraud Detection Engine

STUB — Full implementation in B16.

This module is imported by transaction_service.py (B08) so that the call
  await fraud_service.evaluate_transaction(db, transaction, sender)
compiles and runs without error at the B08 stage.

B16 will replace evaluate_transaction() with the full 6-rule engine:
  HIGH_AMOUNT, HIGH_VELOCITY, FAILED_PINS, NEW_ACCOUNT_LARGE,
  ROUND_NUMBERS, NIGHT_ACTIVITY.

Rules enforced here (stub):
  Point 19 — Fraud detection runs AFTER every completed transaction, NEVER
              before, and NEVER inside the money-movement db.begin() block.
"""
from __future__ import annotations

import logging

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.database import Transaction, User

logger = logging.getLogger("easypay.fraud")


async def evaluate_transaction(
    db: AsyncSession,
    transaction: Transaction,
    sender: User,
) -> None:
    """
    Evaluate a completed transaction against all fraud rules.

    Stub: logs the transaction and returns immediately.
    B16 will implement the full rule engine and FraudFlag persistence.

    Args:
        db:          Active AsyncSession (a NEW session — NOT the one used for
                     the money movement, which is already committed by now).
        transaction: The completed Transaction ORM object.
        sender:      The User ORM object for the transaction sender.
    """
    logger.debug(
        "fraud_service.evaluate_transaction — stub — tx_id=%s amount=%s sender=%s",
        transaction.id,
        transaction.amount,
        sender.phone_number,
    )
    # B16 will add: run 6 rules, create FraudFlag rows, update user.risk_score,
    # auto-freeze wallet if risk_score > 80, notify admin via FCM.
