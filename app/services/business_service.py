"""
app/services/business_service.py — EasyPay v3.0 Business Verification Service

Critical Rules Enforced:
  Rule  8 — ALL Cloudinary uploads use type="private"
             Folder: easypay/business/{user_id}/{sanitized_document_type}
  Rule 14 — NEVER auto-approve below 0.85 AI confidence
  Point 6 — Strip DeepSeek markdown fences before json.loads()
             (handled internally by call_deepseek_vision via _parse_response)
  Point 15 — calculate_and_save_tier() MUST be called after business approval
  Sync    — user.business_status AND BusinessProfile.verification_status
             must always be updated together
"""
from __future__ import annotations

import base64
import logging
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

import cloudinary
import cloudinary.uploader
import cloudinary.utils
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.deepseek import call_deepseek_vision
from app.core.dependencies import calculate_and_save_tier
from app.core.exceptions import AIServiceUnavailableError, EasyPayException
from app.models.database import (
    BusinessDocument,
    BusinessProfile,
    Notification,
    User,
)
from app.schemas.business import BusinessDocumentUploadRequest, BusinessRegisterRequest

logger = logging.getLogger(__name__)

# ── Cloudinary client config ──────────────────────────────────────────────────
cloudinary.config(
    cloud_name=settings.CLOUDINARY_CLOUD_NAME,
    api_key=settings.CLOUDINARY_API_KEY,
    api_secret=settings.CLOUDINARY_API_SECRET,
)

# ── Supported document types (also exposed via GET /business/supported-documents) ─
SUPPORTED_DOCUMENTS: list[str] = [
    "NTN Certificate",
    "Business Registration",
    "Bank Statement",
    "Shop Rent Agreement",
    "SECP Incorporation Certificate",
    "Memorandum of Association",
]

# ── DeepSeek Vision prompt for business document review ──────────────────────
_REVIEW_PROMPT = (
    "You are a financial compliance officer reviewing a business verification document. "
    "Analyze the provided image and return ONLY a valid JSON object with no additional text:\n"
    '{"is_valid": true, "confidence": 0.000, "document_type_detected": "...", '
    '"rejection_reason": null}\n\n'
    "Rules:\n"
    "- is_valid: true only if the document appears authentic, legible, and unaltered\n"
    "- confidence: float 0.0–1.0 rounded to 3 decimal places\n"
    "- rejection_reason: null when is_valid is true; brief human-readable reason when false"
)

# ── httpx timeout (mirrors deepseek.py Rule 5) ───────────────────────────────
_TIMEOUT = httpx.Timeout(connect=10.0, read=30.0, write=30.0, pool=5.0)


# ─────────────────────────────────────────────────────────────────────────────
# INTERNAL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _sanitize_doc_type(document_type: str) -> str:
    """Convert 'NTN Certificate' → 'ntn_certificate' for Cloudinary paths."""
    return document_type.replace(" ", "_").lower()


async def _download_cloudinary_image(public_id: str) -> str:
    """
    Generate a signed download URL for a private Cloudinary asset, download
    the image with httpx, and return a base64-encoded string.

    Used by submit_for_ai_review to feed images to DeepSeek Vision.
    """
    signed_url, _ = cloudinary.utils.cloudinary_url(
        public_id,
        resource_type="image",
        type="private",
        sign_url=True,
        secure=True,
    )
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        response = await client.get(signed_url)
        response.raise_for_status()
    return base64.b64encode(response.content).decode("utf-8")


def _insert_notification(
    db: AsyncSession,
    user_id,
    title: str,
    body: str,
) -> None:
    """Stub: insert a system Notification row. B13 wires the actual FCM push."""
    notif = Notification(
        user_id=user_id,
        title=title,
        body=body,
        type="system",
        data={},
    )
    db.add(notif)


# ─────────────────────────────────────────────────────────────────────────────
# register_business
# ─────────────────────────────────────────────────────────────────────────────

async def register_business(
    db: AsyncSession,
    user_id: str,
    data: BusinessRegisterRequest,
) -> BusinessProfile:
    """
    Register a new business profile.

    Requirements:
      - User must be Tier 2 (cnic_verified AND biometric_verified).
      - Only one BusinessProfile per user (unique constraint on user_id).
    """
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None:
        raise EasyPayException(
            detail="User not found.",
            error_code="USER_NOT_FOUND",
        )

    # Tier 2 gate: cnic_verified + biometric_verified required
    if not (user.cnic_verified and user.biometric_verified):
        raise EasyPayException(
            detail=(
                "Business registration requires KYC Tier 2. "
                "Complete CNIC upload and biometric verification first."
            ),
            error_code="KYC_TIER_INSUFFICIENT",
        )

    # Prevent duplicate registration
    existing_result = await db.execute(
        select(BusinessProfile).where(BusinessProfile.user_id == user_id)
    )
    if existing_result.scalar_one_or_none() is not None:
        raise EasyPayException(
            detail="A business profile already exists for this account.",
            error_code="BUSINESS_ALREADY_REGISTERED",
        )

    profile = BusinessProfile(
        user_id=user.id,
        business_name=data.business_name,
        business_type=data.business_type,
        ntn_number=data.ntn_number,
        business_address=data.business_address,
        verification_status="pending",
    )
    db.add(profile)

    # Mark user account type as business
    user.account_type = "business"

    await db.commit()
    await db.refresh(profile)
    return profile


# ─────────────────────────────────────────────────────────────────────────────
# upload_business_document
# ─────────────────────────────────────────────────────────────────────────────

async def upload_business_document(
    db: AsyncSession,
    user_id: str,
    data: BusinessDocumentUploadRequest,
) -> BusinessDocument:
    """
    Upload a single business document to Cloudinary (private) and persist a
    BusinessDocument record.

    Rule 8: Cloudinary type="private".
    Folder: easypay/business/{user_id}
    Public ID: {sanitized_document_type}
    Idempotent: re-uploading the same document_type replaces the previous record.
    """
    # Verify business profile exists and is in an uploadable state
    profile_result = await db.execute(
        select(BusinessProfile).where(BusinessProfile.user_id == user_id)
    )
    profile = profile_result.scalar_one_or_none()
    if profile is None:
        raise EasyPayException(
            detail="Business profile not found. Please register your business first.",
            error_code="BUSINESS_NOT_FOUND",
        )

    if profile.verification_status not in ("pending", "rejected"):
        raise EasyPayException(
            detail=(
                f"Cannot upload documents when business status is "
                f"'{profile.verification_status}'."
            ),
            error_code="BUSINESS_INVALID_STATE",
        )

    # ── Cloudinary private upload (Rule 8) ────────────────────────────────────
    sanitized = _sanitize_doc_type(data.document_type)
    doc_uri = f"data:image/jpeg;base64,{data.image_base64}"

    upload_result = cloudinary.uploader.upload(
        doc_uri,
        folder=f"easypay/business/{user_id}",
        public_id=sanitized,
        overwrite=True,
        resource_type="image",
        type="private",
    )
    secure_url: str = upload_result["secure_url"]

    # ── Upsert: replace existing doc of same type ─────────────────────────────
    existing_result = await db.execute(
        select(BusinessDocument).where(
            BusinessDocument.business_id == profile.id,
            BusinessDocument.document_type == data.document_type,
        )
    )
    existing = existing_result.scalar_one_or_none()

    if existing is not None:
        existing.cloudinary_url = secure_url
        existing.ai_verdict = None
        existing.is_valid = None
        existing.confidence_score = None
        await db.commit()
        await db.refresh(existing)
        return existing

    doc = BusinessDocument(
        business_id=profile.id,
        document_type=data.document_type,
        cloudinary_url=secure_url,
    )
    db.add(doc)
    await db.commit()
    await db.refresh(doc)
    return doc


# ─────────────────────────────────────────────────────────────────────────────
# submit_for_ai_review
# ─────────────────────────────────────────────────────────────────────────────

async def submit_for_ai_review(
    db: AsyncSession,
    user_id: str,
) -> dict[str, Any]:
    """
    Run DeepSeek Vision on every uploaded document and apply the verdict:

      ALL valid + avg confidence >= 0.85  → auto_approve  (Rule 14)
      ALL valid + avg confidence 0.60–0.84 → flag_manual_review
      Any invalid document                 → auto_reject

    Point 6: DeepSeek JSON is stripped of markdown fences inside
    call_deepseek_vision (via _parse_response in deepseek.py).
    Point 15: calculate_and_save_tier() called after approval → Tier 4.
    """
    # Fetch profile
    profile_result = await db.execute(
        select(BusinessProfile).where(BusinessProfile.user_id == user_id)
    )
    profile = profile_result.scalar_one_or_none()
    if profile is None:
        raise EasyPayException(
            detail="Business profile not found.",
            error_code="BUSINESS_NOT_FOUND",
        )

    if profile.verification_status not in ("pending", "rejected"):
        raise EasyPayException(
            detail=(
                f"Cannot submit for review when business status is "
                f"'{profile.verification_status}'."
            ),
            error_code="BUSINESS_INVALID_STATE",
        )

    # Fetch all documents
    docs_result = await db.execute(
        select(BusinessDocument).where(BusinessDocument.business_id == profile.id)
    )
    documents = list(docs_result.scalars().all())

    if not documents:
        raise EasyPayException(
            detail=(
                "No documents uploaded. "
                "Please upload at least one business document before submitting."
            ),
            error_code="BUSINESS_NO_DOCUMENTS",
        )

    # Mark profile as under review while processing
    profile.verification_status = "under_review"
    profile.submitted_at = datetime.now(timezone.utc)
    await db.commit()

    # Fetch user for status sync and notifications
    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalar_one()

    # ── AI review loop ────────────────────────────────────────────────────────
    rejection_reasons: list[str] = []
    confidence_scores: list[Decimal] = []
    all_valid = True

    for doc in documents:
        public_id = f"easypay/business/{user_id}/{_sanitize_doc_type(doc.document_type)}"
        try:
            image_base64 = await _download_cloudinary_image(public_id)
        except (httpx.HTTPError, Exception) as exc:
            logger.error(
                "Failed to download Cloudinary document %s for user %s: %s",
                public_id, user_id, exc,
            )
            raise AIServiceUnavailableError(
                detail="Could not retrieve business document for AI review. Please try again.",
                error_code="BUSINESS_DOC_UNAVAILABLE",
            ) from exc

        try:
            verdict: dict[str, Any] = await call_deepseek_vision(
                image_base64, _REVIEW_PROMPT
            )
        except AIServiceUnavailableError:
            # Re-raise so the route handler returns 503; no partial commit
            raise

        is_valid: bool = bool(verdict.get("is_valid", False))
        raw_confidence = verdict.get("confidence", 0.0)
        confidence = Decimal(str(raw_confidence)).quantize(Decimal("0.001"))
        rejection_reason: str | None = verdict.get("rejection_reason")

        # Persist AI verdict on the document record
        doc.ai_verdict = verdict
        doc.is_valid = is_valid
        doc.confidence_score = confidence

        confidence_scores.append(confidence)
        if not is_valid:
            all_valid = False
            reason = rejection_reason or f"Document '{doc.document_type}' failed AI validation."
            rejection_reasons.append(reason)

    await db.commit()

    # ── Apply verdict ─────────────────────────────────────────────────────────
    avg_confidence = (
        sum(confidence_scores) / Decimal(len(confidence_scores))
        if confidence_scores
        else Decimal("0.000")
    )
    avg_confidence = avg_confidence.quantize(Decimal("0.001"))

    profile.ai_confidence_score = avg_confidence
    profile.reviewed_at = datetime.now(timezone.utc)

    if not all_valid:
        # Any invalid document → reject (Rule 14)
        profile.verification_status = "rejected"
        profile.rejection_reasons = rejection_reasons
        user.business_status = "rejected"
        _insert_notification(
            db,
            user.id,
            title="Business Verification Rejected",
            body=f"Your business verification was rejected. Reason(s): {'; '.join(rejection_reasons)}",
        )
        await db.commit()
        return {
            "verdict": "rejected",
            "message": "Business verification rejected due to invalid documents.",
            "rejection_reasons": rejection_reasons,
            "ai_confidence_score": str(avg_confidence),
        }

    if avg_confidence >= Decimal("0.85"):
        # ALL valid + avg >= 0.85 → auto-approve (Rule 14)
        profile.verification_status = "approved"
        profile.rejection_reasons = []
        user.business_status = "approved"
        await calculate_and_save_tier(db, user)  # → Tier 4 (Point 15)
        _insert_notification(
            db,
            user.id,
            title="Business Approved ✅",
            body="Congratulations! Your business has been verified. You are now Tier 4.",
        )
        await db.commit()
        return {
            "verdict": "approved",
            "message": "Business verification approved. You are now Tier 4.",
            "ai_confidence_score": str(avg_confidence),
        }

    # avg 0.60–0.84 → manual review
    profile.verification_status = "under_review"
    profile.rejection_reasons = []
    user.business_status = "under_review"
    _insert_notification(
        db,
        user.id,
        title="Business Under Review",
        body="Your business documents are under manual review. We will notify you shortly.",
    )
    await db.commit()
    return {
        "verdict": "under_review",
        "message": "Your documents are under manual review. We will notify you within 24–48 hours.",
        "ai_confidence_score": str(avg_confidence),
    }


# ─────────────────────────────────────────────────────────────────────────────
# resubmit_business
# ─────────────────────────────────────────────────────────────────────────────

async def resubmit_business(
    db: AsyncSession,
    user_id: str,
) -> dict[str, Any]:
    """
    Reset a rejected business profile back to 'pending' so the user can
    upload updated documents and resubmit for AI review.

    Only allowed when verification_status == 'rejected'.
    Clears rejection_reasons and resets all document AI verdicts.
    """
    profile_result = await db.execute(
        select(BusinessProfile).where(BusinessProfile.user_id == user_id)
    )
    profile = profile_result.scalar_one_or_none()
    if profile is None:
        raise EasyPayException(
            detail="Business profile not found.",
            error_code="BUSINESS_NOT_FOUND",
        )

    if profile.verification_status != "rejected":
        raise EasyPayException(
            detail=(
                f"Resubmission is only allowed when status is 'rejected'. "
                f"Current status: '{profile.verification_status}'."
            ),
            error_code="BUSINESS_INVALID_STATE",
        )

    # Reset profile
    profile.verification_status = "pending"
    profile.rejection_reasons = []
    profile.ai_confidence_score = None
    profile.reviewed_at = None

    # Fetch user for status sync
    user_result = await db.execute(select(User).where(User.id == user_id))
    user = user_result.scalar_one()
    user.business_status = "pending"

    # Reset all document AI verdicts so they will be re-analysed
    docs_result = await db.execute(
        select(BusinessDocument).where(BusinessDocument.business_id == profile.id)
    )
    for doc in docs_result.scalars().all():
        doc.ai_verdict = None
        doc.is_valid = None
        doc.confidence_score = None

    await db.commit()

    return {
        "business_id": str(profile.id),
        "verification_status": profile.verification_status,
    }
