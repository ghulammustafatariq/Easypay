"""
app/services/kyc_service.py — EasyPay v3.0 KYC Service

Three verification steps (Tier 2 → Tier 3):
  Step 1 — process_cnic_upload    : Gemini OCR + Cloudinary private upload + encryption
  Step 2 — process_liveness_check : Face++ face-compare + demo bypass
  Step 3 — process_fingerprint_data: NADRA simulation + SHA-256 fingerprint hashing

Rules Enforced:
  Rule  4 — NEVER store raw fingerprint images — only SHA-256 hash (Point 9)
  Rule  5 — CNIC encrypted with Fernet before DB write (Rule 7)
  Rule  8 — ALL Cloudinary KYC uploads use type="private"
  Point 6 — Gemini may wrap JSON in markdown fences — always strip before parse
  Point 9 — hash_fingerprint_data() uses SHA-256, never Bcrypt (deterministic)
  Point 10 — await asyncio.sleep(2.5) in NADRA simulation for realism
  Point 15 — After each KYC step, verification_tier is explicitly recalculated.
             NEVER assume the tier auto-updates.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import re
import uuid
from datetime import datetime, timezone

import cloudinary
import cloudinary.uploader
import google.generativeai as genai
import httpx
from fastapi import HTTPException
from PIL import Image
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import security
from app.core.config import settings
from app.core.dependencies import calculate_and_save_tier
from app.core.encryption import encrypt_sensitive, hash_fingerprint_data
from app.core.exceptions import AIServiceUnavailableError, EasyPayException
from app.models.database import FingerprintScan, Notification, User
from app.schemas.kyc import (
    CNICExtractedData,
    FingerprintDataRequest,
    FingerprintVerifyResponse,
    LivenessResult,
    LivenessVerifyRequest,
)

logger = logging.getLogger("easypay")

# ── One-time SDK configuration ────────────────────────────────────────────────
cloudinary.config(
    cloud_name=settings.CLOUDINARY_CLOUD_NAME,
    api_key=settings.CLOUDINARY_API_KEY,
    api_secret=settings.CLOUDINARY_API_SECRET,
    secure=True,
)
genai.configure(api_key=settings.GEMINI_API_KEY)

# ── NADRA result message (exact string required by spec) ──────────────────────
_NADRA_SUCCESS_MSG = (
    "Biometric data successfully verified via secure NADRA API integration."
)

# ── Demo bypass phone ─────────────────────────────────────────────────────────
_DEMO_BYPASS_PHONE = "+920000000000"


# ══════════════════════════════════════════════════════════════════════════════
# INTERNAL HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _parse_uuid(user_id: str | uuid.UUID) -> uuid.UUID:
    if isinstance(user_id, uuid.UUID):
        return user_id
    return uuid.UUID(str(user_id))


def _strip_fences(text: str) -> str:
    """
    Strip Markdown code fences that Gemini may wrap around JSON responses.
    Point 6: always strip before json.loads().
    """
    text = re.sub(r"```(?:json)?\s*", "", text)
    text = text.replace("```", "")
    return text.strip()


async def _fetch_user(db: AsyncSession, uid: uuid.UUID) -> User:
    result = await db.execute(select(User).where(User.id == uid))
    user = result.scalars().first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


# ══════════════════════════════════════════════════════════════════════════════
# STEP 1 — CNIC UPLOAD + GEMINI OCR
# ══════════════════════════════════════════════════════════════════════════════

async def process_cnic_upload(
    db: AsyncSession,
    user_id: str | uuid.UUID,
    front_base64: str,
    back_base64: str,
) -> CNICExtractedData:
    """
    1. Upload front + back CNIC images to Cloudinary with type="private".
    2. Run Gemini 2.5 Flash OCR on the front image.
    3. Encrypt the extracted CNIC number (Rule 7).
    4. Persist URLs + encrypted CNIC on User. Set cnic_verified=True, tier to max 2.
    5. Return CNICExtractedData.

    Rule 8: type="private" — CNIC images must NOT be publicly accessible.
    Point 6: Strip Gemini markdown fences before json.loads().
    Point 15: verification_tier is explicitly set, never auto-calculated.
    """
    uid = _parse_uuid(user_id)
    user = await _fetch_user(db, uid)

    # ── 1. Cloudinary private uploads ─────────────────────────────────────────
    front_uri = f"data:image/jpeg;base64,{front_base64}"
    back_uri = f"data:image/jpeg;base64,{back_base64}"

    front_result = cloudinary.uploader.upload(
        front_uri,
        folder=f"easypay/cnic/{uid}",
        public_id="front",
        overwrite=True,
        resource_type="image",
        type="private",
    )
    back_result = cloudinary.uploader.upload(
        back_uri,
        folder=f"easypay/cnic/{uid}",
        public_id="back",
        overwrite=True,
        resource_type="image",
        type="private",
    )

    front_url: str = front_result["secure_url"]
    back_url: str = back_result["secure_url"]

    # ── 2. Gemini OCR ─────────────────────────────────────────────────────────
    img_bytes = base64.b64decode(front_base64)
    pil_image = Image.open(io.BytesIO(img_bytes)).convert("RGB")

    prompt = (
        "You are a document OCR assistant. Extract the following fields from "
        "this Pakistani CNIC (National Identity Card) image and return ONLY a "
        "valid JSON object with no additional text:\n"
        '{"cnic_number": "XXXXX-XXXXXXX-X", "full_name": "...", '
        '"date_of_birth": "DD/MM/YYYY", "expiry_date": "DD/MM/YYYY"}'
    )

    try:
        model = genai.GenerativeModel("gemini-2.5-flash")
        response = model.generate_content([prompt, pil_image])
        raw_text: str = response.text
    except Exception as exc:
        logger.error("Gemini OCR failed for user %s: %s", uid, exc)
        raise AIServiceUnavailableError(
            detail="CNIC OCR service is temporarily unavailable. Please try again.",
            error_code="KYC_OCR_UNAVAILABLE",
        ) from exc

    # Point 6 — strip markdown fences before parsing
    cleaned = _strip_fences(raw_text)
    try:
        extracted: dict = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        logger.error("Gemini OCR returned unparseable JSON for user %s: %r", uid, cleaned)
        raise EasyPayException(
            detail="Could not parse CNIC data from the uploaded image. Ensure the image is clear.",
            error_code="KYC_OCR_PARSE_ERROR",
        ) from exc

    cnic_data = CNICExtractedData(**extracted)

    # ── 3. Encrypt CNIC number (Rule 7) ───────────────────────────────────────
    encrypted_cnic = encrypt_sensitive(cnic_data.cnic_number)

    # ── 4. Persist on User model ───────────────────────────────────────────────
    user.cnic_encrypted = encrypted_cnic
    user.cnic_front_url = front_url
    user.cnic_back_url = back_url
    user.cnic_verified = True

    # Point 15: recalculate tier using live flags (CNIC alone = Tier 1 at most;
    # Tier 2 requires BOTH cnic_verified + biometric_verified per get_user_tier)
    new_tier = await calculate_and_save_tier(db, user)

    # Notification — FCM wired in B13; insert record now (Rule 11)
    db.add(Notification(
        user_id=uid,
        title="CNIC Verified ✅",
        body="Your CNIC has been verified. Proceed to face verification to unlock Tier 2.",
        type="system",
        data={"step": "cnic", "tier": new_tier},
    ))
    await db.commit()
    logger.info("CNIC upload and verification completed for user %s (tier→%d)", uid, new_tier)

    return cnic_data


# ══════════════════════════════════════════════════════════════════════════════
# STEP 2 — LIVENESS CHECK (Face++)
# ══════════════════════════════════════════════════════════════════════════════

async def process_liveness_check(
    db: AsyncSession,
    user_id: str | uuid.UUID,
    data: LivenessVerifyRequest,
) -> LivenessResult:
    """
    1. Upload selfie to Cloudinary (type="private").
    2. Demo bypass for +920000000000.
    3. Face++ /compare: selfie vs stored CNIC front URL.
       confidence > 80.0 → match. Face++ API failure → EasyPayException.
    4. On success: biometric_verified=True, tier to max 3.
    5. Return LivenessResult.

    face_match_confidence is normalised to 0.0–1.0 (Face++ returns 0–100).
    """
    uid = _parse_uuid(user_id)
    user = await _fetch_user(db, uid)

    if not user.cnic_front_url:
        raise EasyPayException(
            detail="CNIC must be uploaded and verified before running liveness check.",
            error_code="KYC_CNIC_NOT_VERIFIED",
        )

    # ── 1. Upload selfie to Cloudinary (private) ──────────────────────────────
    selfie_uri = f"data:image/jpeg;base64,{data.selfie_base64}"
    selfie_result = cloudinary.uploader.upload(
        selfie_uri,
        folder=f"easypay/selfies/{uid}",
        public_id="liveness",
        overwrite=True,
        resource_type="image",
        type="private",
    )
    selfie_url: str = selfie_result["secure_url"]

    user.liveness_selfie_url = selfie_url

    # ── 2. Demo bypass ────────────────────────────────────────────────────────
    if user.phone_number == _DEMO_BYPASS_PHONE:
        user.biometric_verified = True
        user.biometric_verified_at = datetime.now(timezone.utc)
        new_tier = await calculate_and_save_tier(db, user)
        db.add(Notification(
            user_id=uid,
            title="Identity Verified ✅",
            body=f"Face verification passed. Tier {new_tier} unlocked.",
            type="system",
            data={"step": "liveness", "tier": new_tier},
        ))
        await db.commit()
        logger.info("Liveness demo bypass for user %s (tier→%d)", uid, new_tier)
        return LivenessResult(
            is_live_person=True,
            face_match_confidence=0.999,
            success=True,
        )

    # ── 3. Face++ face-compare ────────────────────────────────────────────────
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                f"{settings.FACEPLUSPLUS_BASE_URL}/facepp/v3/compare",
                data={
                    "api_key": settings.FACEPLUSPLUS_API_KEY,
                    "api_secret": settings.FACEPLUSPLUS_API_SECRET,
                    "image_url1": selfie_url,
                    "image_url2": user.cnic_front_url,
                },
            )
            resp.raise_for_status()
            payload = resp.json()
    except httpx.HTTPStatusError as exc:
        logger.error("Face++ HTTP error for user %s: %s", uid, exc)
        raise EasyPayException(
            detail="Face verification service returned an error. Please retry.",
            error_code="KYC_FACEPP_HTTP_ERROR",
        ) from exc
    except httpx.RequestError as exc:
        logger.error("Face++ request error for user %s: %s", uid, exc)
        raise EasyPayException(
            detail="Face verification service is unreachable. Please retry.",
            error_code="KYC_FACEPP_UNAVAILABLE",
        ) from exc

    # Face++ returns confidence as a float 0–100
    raw_confidence: float = float(payload.get("confidence", 0.0))
    is_match: bool = raw_confidence > 80.0
    normalised: float = round(raw_confidence / 100.0, 4)

    if is_match:
        user.biometric_verified = True
        user.biometric_verified_at = datetime.now(timezone.utc)
        # Point 15: recalculate from live flags — cnic+biometric → Tier 2
        new_tier = await calculate_and_save_tier(db, user)
        db.add(Notification(
            user_id=uid,
            title="Identity Verified ✅",
            body=f"Face verification passed. Tier {new_tier} unlocked.",
            type="system",
            data={"step": "liveness", "tier": new_tier},
        ))

    await db.commit()
    logger.info(
        "Liveness check for user %s: confidence=%.2f matched=%s",
        uid, raw_confidence, is_match,
    )

    return LivenessResult(
        is_live_person=is_match,
        face_match_confidence=normalised,
        success=is_match,
    )


# ══════════════════════════════════════════════════════════════════════════════
# STEP 3 — FINGERPRINT + NADRA SIMULATION
# ══════════════════════════════════════════════════════════════════════════════

async def process_fingerprint_data(
    db: AsyncSession,
    user_id: str | uuid.UUID,
    data: FingerprintDataRequest,
) -> FingerprintVerifyResponse:
    """
    1. Validate exactly 8 fingerprint features (schema enforces min/max=8).
    2. SHA-256 hash each finger's feature dict (Point 9 — never store raw data).
    3. Persist each hash as a FingerprintScan row.
    4. Simulate NADRA VERISYS with a 2.5-second delay (Point 10).
    5. Set fingerprint_verified=True, nadra_verified=True, tier to max 3.
    6. Return FingerprintVerifyResponse with exact required message.

    Point 4: Raw fingerprint images are never passed — the mobile app sends
             only numeric feature vectors extracted on-device by ML Kit.
    """
    uid = _parse_uuid(user_id)
    user = await _fetch_user(db, uid)

    # ── 1. Validate count (also enforced by schema min/max=8) ─────────────────
    if len(data.fingers) != 8:
        raise EasyPayException(
            detail="Exactly 8 fingerprint records are required.",
            error_code="KYC_FINGERPRINT_COUNT_INVALID",
        )

    # ── 2. Generate NADRA reference ───────────────────────────────────────────
    verisys_ref: str = security.generate_reference()

    # ── 3. Hash each finger + persist FingerprintScan rows ───────────────────
    # Point 9: hash_fingerprint_data uses SHA-256 (deterministic, NOT Bcrypt)
    total_quality = 0
    for finger in data.fingers:
        feature_dict = finger.model_dump()
        pattern_hash = hash_fingerprint_data(feature_dict)
        total_quality += finger.quality_score

        scan = FingerprintScan(
            user_id=uid,
            finger_position=finger.position,
            ridge_count=finger.ridge_count,
            minutiae_points=finger.minutiae_points,
            quality_score=finger.quality_score,
            pattern_hash=pattern_hash,
            verisys_ref=verisys_ref,
        )
        db.add(scan)

    # ── 4. NADRA simulation delay (Point 10) ──────────────────────────────────
    await asyncio.sleep(2.5)

    # ── 5. Update user flags (Point 15: recalculate from live flags) ──────────
    now_utc = datetime.now(timezone.utc)
    user.fingerprint_verified = True
    user.fingerprint_verified_at = now_utc
    user.nadra_verified = True
    user.nadra_verification_id = verisys_ref
    # fingerprint_verified + nadra_verified → get_user_tier returns 3
    new_tier = await calculate_and_save_tier(db, user)

    db.add(Notification(
        user_id=uid,
        title="NADRA Verified ✅",
        body=f"Fingerprint biometric matched via NADRA VERISYS. Tier {new_tier} unlocked.",
        type="system",
        data={"step": "fingerprint", "nadra_ref": verisys_ref, "tier": new_tier},
    ))
    await db.commit()
    logger.info(
        "Fingerprint verification completed for user %s (ref=%s, tier→%d)",
        uid, verisys_ref, new_tier,
    )

    # ── 6. Calculate average confidence from quality scores ───────────────────
    avg_quality = total_quality / len(data.fingers)
    confidence = round(avg_quality / 100.0, 4)

    return FingerprintVerifyResponse(
        matched=True,
        verification_id=verisys_ref,
        confidence=confidence,
        message=_NADRA_SUCCESS_MSG,
    )
