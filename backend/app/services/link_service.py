from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import urlparse

from app.config import Settings
from app.database import Database
from app.models import FlowType, LinkStatus, Role, UserStatus
from app.security import (
    generate_public_id,
    generate_secure_token,
    sign_flow_proof,
    validate_destination_url,
    verify_flow_proof,
)
from app.services.quota_service import QuotaService
from app.services.user_service import PermissionErrorKodez, UserService


class LinkError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400, redirect_url: Optional[str] = None):
        self.code = code
        self.message = message
        self.status_code = status_code
        self.redirect_url = redirect_url
        super().__init__(message)


class LinkService:
    def __init__(self, db: Database, settings: Settings, user_service: UserService, quota_service: QuotaService):
        self.db = db
        self.settings = settings
        self.user_service = user_service
        self.quota_service = quota_service
        self._own_hosts = {
            urlparse(settings.PUBLIC_SITE_URL).hostname or "link.kodez.dev",
            urlparse(settings.PUBLIC_API_URL).hostname or "api-link.kodez.dev",
        }

    async def create_link(
        self,
        creator_telegram_id: int,
        original_url: str,
        ttl_days: Optional[int] = None,
        single_use: Optional[bool] = None,
        source: str = "telegram",
    ) -> dict[str, Any]:
        # 1. Validate URL BEFORE checking or touching quota (invalid URLs never consume quota)
        clean_url = validate_destination_url(original_url, own_hosts=self._own_hosts)

        # 2. Verify central permissions
        role, status = await self.user_service.get_effective_role(creator_telegram_id)
        if status != UserStatus.ACTIVE or role == Role.UNAUTHORIZED:
            raise PermissionErrorKodez("Your account is not authorized to generate links.")

        is_free = role == Role.FREE
        reserved_date: Optional[str] = None
        quota_used: Optional[int] = None
        quota_limit: Optional[int] = None

        # 3. Enforce atomic daily quota strictly for Free users
        if is_free:
            reserved_date, quota_used, quota_limit = await self.quota_service.reserve_free_slot(creator_telegram_id)

        # 4. Generate cryptographically unpredictable tokens & persist link
        now = self.quota_service.current_utc()
        effective_ttl = ttl_days if ttl_days is not None else self.settings.DEFAULT_LINK_TTL_DAYS
        expires_at = now + timedelta(days=effective_ttl)
        public_id = generate_public_id()
        user_open_token = generate_secure_token(24)
        kodez_open_token = generate_secure_token(24) if is_free else None
        unlock_token = generate_secure_token(24)
        flow_type = FlowType.FREE.value if is_free else FlowType.APPROVED.value

        doc = {
            "public_id": public_id,
            "creator_telegram_id": creator_telegram_id,
            "original_url": clean_url,
            "user_open_token": user_open_token,
            "kodez_open_token": kodez_open_token,
            "unlock_token": unlock_token,
            "legacy_token": None,
            "flow_type": flow_type,
            "status": LinkStatus.ACTIVE.value,
            "single_use": bool(single_use if single_use is not None else self.settings.SINGLE_USE_DEFAULT),
            "created_at": now,
            "expires_at": expires_at,
            "click_count": 0,
            "metadata": {"source": source, "creator_role": role.value},
        }
        try:
            await self.db.links.insert_one(doc)
        except Exception:
            # Compensating rollback: failed DB writes must NEVER consume Free quota
            if is_free and reserved_date is not None:
                await self.quota_service.release_free_slot(creator_telegram_id, reserved_date)
            raise

        await self.user_service.log_activity(
            "link.created",
            creator_telegram_id,
            None,
            {"public_id": public_id, "flow_type": flow_type, "source": source},
        )
        return {
            "public_id": public_id,
            "flow_type": flow_type,
            "user_open_url": f"{self.settings.PUBLIC_SITE_URL}/u/{user_open_token}",
            "expires_at": expires_at.isoformat(),
            "quota": {
                "unlimited": not is_free,
                "used": quota_used,
                "limit": quota_limit,
                "remaining": (
                    (quota_limit - quota_used)
                    if (is_free and quota_limit is not None and quota_used is not None)
                    else None
                ),
            },
        }

    async def _find_by_token(self, token: str) -> tuple[dict[str, Any], str]:
        """Resolve which stage a token belongs to without leaking destination URLs."""
        doc = await self.db.links.find_one({
            "$or": [
                {"user_open_token": token},
                {"kodez_open_token": token},
                {"unlock_token": token},
                {"legacy_token": token},
            ]
        })
        if not doc:
            raise LinkError("NOT_FOUND", "This link is invalid or does not exist.", 404)

        now = self.quota_service.current_utc()
        if doc.get("status") == LinkStatus.REVOKED.value:
            raise LinkError("REVOKED", "This link has been revoked by an administrator.", 410)
        if doc.get("status") == LinkStatus.USED.value:
            raise LinkError("ALREADY_USED", "This single-use link has already been unlocked.", 410)

        expires_at = doc.get("expires_at")
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if now >= expires_at:
                await self.db.links.update_one({"_id": doc["_id"]}, {"$set": {"status": LinkStatus.EXPIRED.value}})
                raise LinkError("EXPIRED", "This link has expired.", 410)

        if doc.get("user_open_token") == token:
            return doc, "user_open"
        if doc.get("kodez_open_token") == token:
            return doc, "kodez_open"
        if doc.get("legacy_token") == token:
            return doc, "legacy_unlock"
        return doc, "unlock"

    async def inspect_token(self, token: str, flow_proof: Optional[str] = None) -> dict[str, Any]:
        """Return safe stage metadata (NEVER returns original_url prior to verified unlock)."""
        doc, stage_name = await self._find_by_token(token)
        flow_type = doc["flow_type"]
        public_id = doc["public_id"]
        entry_url = f"{self.settings.PUBLIC_SITE_URL}/u/{doc['user_open_token']}" if doc.get("user_open_token") else None

        if flow_type == FlowType.FREE.value:
            total_steps = 3
            if stage_name == "user_open":
                return {
                    "public_id": public_id,
                    "stage": "user_open",
                    "step": 1,
                    "total_steps": total_steps,
                    "flow_type": flow_type,
                    "title": "Step 1 of 3 — Open Link Verification",
                    "instruction": "Review the link notice below and click Continue to proceed to the KODEZ verification stage.",
                    "cta_label": "Continue to KODEZ Step",
                }
            if stage_name == "kodez_open":
                if not verify_flow_proof(self.settings.FLOW_SIGNING_SECRET, flow_proof, public_id, min_stage=1):
                    raise LinkError("STAGE_REQUIRED", "Please start from the original link.", 403, redirect_url=entry_url)
                return {
                    "public_id": public_id,
                    "stage": "kodez_open",
                    "step": 2,
                    "total_steps": total_steps,
                    "flow_type": flow_type,
                    "title": "Step 2 of 3 — KODEZ Intermediate Step",
                    "instruction": "Free-tier links include this KODEZ transit step. Click Continue to reach the final unlock page.",
                    "cta_label": "Continue to Unlock Page",
                }
            if stage_name == "unlock":
                if not verify_flow_proof(self.settings.FLOW_SIGNING_SECRET, flow_proof, public_id, min_stage=2):
                    raise LinkError(
                        "STAGE_REQUIRED",
                        "Complete the preceding KODEZ open-link step first.",
                        403,
                        redirect_url=entry_url,
                    )
                return {
                    "public_id": public_id,
                    "stage": "unlock",
                    "step": 3,
                    "total_steps": total_steps,
                    "flow_type": flow_type,
                    "title": "Step 3 of 3 — Ready to Unlock",
                    "instruction": "Verification complete. Click Unlock Destination to proceed safely to the target URL.",
                    "cta_label": "Unlock Destination",
                }
        elif flow_type == FlowType.APPROVED.value:
            total_steps = 2
            if stage_name == "user_open":
                return {
                    "public_id": public_id,
                    "stage": "user_open",
                    "step": 1,
                    "total_steps": total_steps,
                    "flow_type": flow_type,
                    "title": "Step 1 of 2 — Open Link",
                    "instruction": "Approved direct flow enabled. Click Continue to reach the unlock page.",
                    "cta_label": "Continue to Unlock",
                }
            if stage_name == "unlock":
                if not verify_flow_proof(self.settings.FLOW_SIGNING_SECRET, flow_proof, public_id, min_stage=1):
                    raise LinkError(
                        "STAGE_REQUIRED",
                        "Please open this link from its starting URL.",
                        403,
                        redirect_url=entry_url,
                    )
                return {
                    "public_id": public_id,
                    "stage": "unlock",
                    "step": 2,
                    "total_steps": total_steps,
                    "flow_type": flow_type,
                    "title": "Step 2 of 2 — Unlock Destination",
                    "instruction": "Click Unlock Destination to open the verified link.",
                    "cta_label": "Unlock Destination",
                }

        # Legacy migrated links preserve direct unlock backward compatibility
        return {
            "public_id": public_id,
            "stage": "legacy_unlock",
            "step": 1,
            "total_steps": 1,
            "flow_type": FlowType.LEGACY.value,
            "title": "Unlock Destination",
            "instruction": "Click Unlock Destination to continue to your link.",
            "cta_label": "Unlock Destination",
        }

    async def continue_token(self, token: str, flow_proof: Optional[str] = None) -> dict[str, Any]:
        """Server-controlled transition between stages or final destination release."""
        doc, stage_name = await self._find_by_token(token)
        flow_type = doc["flow_type"]
        public_id = doc["public_id"]
        entry_url = f"{self.settings.PUBLIC_SITE_URL}/u/{doc['user_open_token']}" if doc.get("user_open_token") else None
        secret = self.settings.FLOW_SIGNING_SECRET
        ttl = self.settings.FLOW_PROOF_TTL_SECONDS

        # Stage 1 -> Stage 2
        if stage_name == "user_open":
            proof = sign_flow_proof(secret, public_id, stage=1, ttl_seconds=ttl)
            if flow_type == FlowType.FREE.value:
                return {
                    "action": "next_stage",
                    "next_url": f"{self.settings.PUBLIC_SITE_URL}/k/{doc['kodez_open_token']}",
                    "flow_proof": proof,
                }
            return {
                "action": "next_stage",
                "next_url": f"{self.settings.PUBLIC_SITE_URL}/unlock/{doc['unlock_token']}",
                "flow_proof": proof,
            }

        # Free Stage 2 -> Unlock Page
        if stage_name == "kodez_open":
            if not verify_flow_proof(secret, flow_proof, public_id, min_stage=1):
                raise LinkError("STAGE_REQUIRED", "Invalid stage progression.", 403, redirect_url=entry_url)
            proof = sign_flow_proof(secret, public_id, stage=2, ttl_seconds=ttl)
            return {
                "action": "next_stage",
                "next_url": f"{self.settings.PUBLIC_SITE_URL}/unlock/{doc['unlock_token']}",
                "flow_proof": proof,
            }

        # Final Unlock Stage (enforce required prior stages)
        if stage_name == "unlock":
            required = 2 if flow_type == FlowType.FREE.value else 1
            if not verify_flow_proof(secret, flow_proof, public_id, min_stage=required):
                raise LinkError(
                    "STAGE_REQUIRED",
                    "Complete all required steps before unlocking.",
                    403,
                    redirect_url=entry_url,
                )

        # Atomic click increment + single-use enforcement
        if doc.get("single_use"):
            updated = await self.db.links.find_one_and_update(
                {"_id": doc["_id"], "status": LinkStatus.ACTIVE.value},
                {"$inc": {"click_count": 1}, "$set": {"status": LinkStatus.USED.value, "used_at": self.quota_service.current_utc()}},
            )
            if not updated:
                raise LinkError("ALREADY_USED", "This single-use link has already been unlocked.", 410)
        else:
            await self.db.links.update_one({"_id": doc["_id"]}, {"$inc": {"click_count": 1}})

        return {
            "action": "unlock",
            "destination_url": doc["original_url"],
            "public_id": public_id,
        }

    async def revoke_link(self, actor_id: int, public_id: str, reason: Optional[str] = None) -> dict[str, Any]:
        await self.user_service.require_admin_or_owner(actor_id)
        updated = await self.db.links.find_one_and_update(
            {"public_id": public_id},
            {"$set": {"status": LinkStatus.REVOKED.value, "revoked_by": actor_id, "revoked_at": self.quota_service.current_utc()}},
            return_document=True,
        )
        if not updated:
            raise LinkError("NOT_FOUND", "Link not found.", 404)
        await self.user_service.log_activity(
            "link.revoked",
            actor_id,
            updated.get("creator_telegram_id"),
            {"public_id": public_id, "reason": reason},
        )
        return updated
