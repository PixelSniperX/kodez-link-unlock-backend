from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from app.config import Settings
from app.database import Database
from app.models import Role, UserStatus


class PermissionErrorKodez(Exception):
    pass


class UserService:
    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.settings = settings

    async def log_activity(
        self,
        event_type: str,
        actor_telegram_id: Optional[int],
        target_telegram_id: Optional[int] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        await self.db.activity_logs.insert_one({
            "event_type": event_type,
            "actor_telegram_id": actor_telegram_id,
            "target_telegram_id": target_telegram_id,
            "metadata": metadata or {},
            "timestamp": datetime.now(timezone.utc),
        })

    async def ensure_owner_seeded(self) -> None:
        if self.settings.BOT_OWNER_ID <= 0:
            return
        now = datetime.now(timezone.utc)
        await self.db.users.update_one(
            {"telegram_id": self.settings.BOT_OWNER_ID},
            {
                "$set": {"role": Role.OWNER.value, "status": UserStatus.ACTIVE.value, "updated_at": now},
                "$setOnInsert": {
                    "telegram_id": self.settings.BOT_OWNER_ID,
                    "username": None,
                    "first_name": "Owner",
                    "created_at": now,
                    "approved_at": now,
                    "approved_by": self.settings.BOT_OWNER_ID,
                    "last_active_at": now,
                },
            },
            upsert=True,
        )

    async def upsert_telegram_user(
        self,
        telegram_id: int,
        username: Optional[str] = None,
        first_name: Optional[str] = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        existing = await self.db.users.find_one({"telegram_id": telegram_id})
        if existing:
            updates: dict[str, Any] = {"last_active_at": now, "updated_at": now}
            if username is not None:
                updates["username"] = username
            if first_name is not None:
                updates["first_name"] = first_name
            if telegram_id == self.settings.BOT_OWNER_ID and existing.get("role") != Role.OWNER.value:
                updates["role"] = Role.OWNER.value
                updates["status"] = UserStatus.ACTIVE.value
            await self.db.users.update_one({"telegram_id": telegram_id}, {"$set": updates})
            existing.update(updates)
            return existing

        initial_role = Role.OWNER.value if telegram_id == self.settings.BOT_OWNER_ID else Role.FREE.value
        doc = {
            "telegram_id": telegram_id,
            "username": username,
            "first_name": first_name,
            "role": initial_role,
            "status": UserStatus.ACTIVE.value,
            "created_at": now,
            "updated_at": now,
            "approved_at": now if initial_role == Role.OWNER.value else None,
            "approved_by": telegram_id if initial_role == Role.OWNER.value else None,
            "last_active_at": now,
        }
        await self.db.users.insert_one(doc)
        await self.log_activity("user.registered", telegram_id, telegram_id, {"role": initial_role})
        return doc

    async def get_user(self, telegram_id: int) -> Optional[dict[str, Any]]:
        return await self.db.users.find_one({"telegram_id": telegram_id})

    async def get_effective_role(self, telegram_id: int) -> tuple[Role, UserStatus]:
        if telegram_id == self.settings.BOT_OWNER_ID and self.settings.BOT_OWNER_ID > 0:
            return Role.OWNER, UserStatus.ACTIVE
        doc = await self.db.users.find_one({"telegram_id": telegram_id})
        if not doc:
            return Role.FREE, UserStatus.ACTIVE
        status = UserStatus(doc.get("status", UserStatus.ACTIVE.value))
        role = Role(doc.get("role", Role.FREE.value))
        if status in {UserStatus.DISABLED, UserStatus.REVOKED}:
            return Role.UNAUTHORIZED, status
        return role, status

    async def require_admin_or_owner(self, actor_id: int) -> Role:
        role, status = await self.get_effective_role(actor_id)
        if status != UserStatus.ACTIVE or role not in {Role.OWNER, Role.ADMIN}:
            raise PermissionErrorKodez("Administrator privileges required.")
        return role

    async def approve_user(self, actor_id: int, target_id: int, reason: Optional[str] = None) -> dict[str, Any]:
        actor_role = await self.require_admin_or_owner(actor_id)
        target = await self.get_user(target_id)
        if target and target.get("role") == Role.OWNER.value:
            raise PermissionErrorKodez("Owner privileges cannot be modified.")
        if target and target.get("role") == Role.ADMIN.value and actor_role != Role.OWNER:
            raise PermissionErrorKodez("Only the Owner can modify administrator accounts.")
        now = datetime.now(timezone.utc)
        await self.db.users.update_one(
            {"telegram_id": target_id},
            {
                "$set": {
                    "role": Role.APPROVED.value,
                    "status": UserStatus.ACTIVE.value,
                    "approved_at": now,
                    "approved_by": actor_id,
                    "updated_at": now,
                },
                "$setOnInsert": {
                    "telegram_id": target_id,
                    "username": None,
                    "first_name": None,
                    "created_at": now,
                    "last_active_at": None,
                },
            },
            upsert=True,
        )
        await self.log_activity("user.approved", actor_id, target_id, {"reason": reason})
        return await self.get_user(target_id)

    async def revoke_user(
        self,
        actor_id: int,
        target_id: int,
        disable_completely: bool = False,
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        """Revoke approval (returns user to FREE or UNAUTHORIZED). Never deletes previously created links."""
        actor_role = await self.require_admin_or_owner(actor_id)
        target = await self.get_user(target_id)
        if not target:
            raise ValueError("Target user not found.")
        if target.get("role") == Role.OWNER.value or target_id == self.settings.BOT_OWNER_ID:
            raise PermissionErrorKodez("Owner privileges cannot be revoked or modified.")
        if target.get("role") == Role.ADMIN.value and actor_role != Role.OWNER:
            raise PermissionErrorKodez("Only the Owner can revoke an administrator.")

        now = datetime.now(timezone.utc)
        new_role = Role.UNAUTHORIZED.value if disable_completely else Role.FREE.value
        new_status = UserStatus.DISABLED.value if disable_completely else UserStatus.ACTIVE.value
        await self.db.users.update_one(
            {"telegram_id": target_id},
            {"$set": {"role": new_role, "status": new_status, "approved_at": None, "approved_by": None, "updated_at": now}},
        )
        if target.get("role") == Role.ADMIN.value:
            await self.db.admins.delete_one({"telegram_id": target_id})
        await self.log_activity(
            "user.disabled" if disable_completely else "user.revoked",
            actor_id,
            target_id,
            {"new_role": new_role, "reason": reason},
        )
        return await self.get_user(target_id)

    async def set_admin_role(
        self,
        actor_id: int,
        target_id: int,
        grant: bool,
        permissions: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        actor_role, _ = await self.get_effective_role(actor_id)
        if actor_role != Role.OWNER:
            raise PermissionErrorKodez("Only the Owner can grant or revoke administrator privileges.")
        if target_id == self.settings.BOT_OWNER_ID:
            raise PermissionErrorKodez("Owner role cannot be reassigned.")
        now = datetime.now(timezone.utc)
        if grant:
            await self.db.users.update_one(
                {"telegram_id": target_id},
                {
                    "$set": {"role": Role.ADMIN.value, "status": UserStatus.ACTIVE.value, "updated_at": now},
                    "$setOnInsert": {"telegram_id": target_id, "created_at": now},
                },
                upsert=True,
            )
            await self.db.admins.update_one(
                {"telegram_id": target_id},
                {"$set": {"telegram_id": target_id, "permissions": permissions or ["*"], "created_at": now, "created_by": actor_id}},
                upsert=True,
            )
            await self.log_activity("admin.granted", actor_id, target_id, {"permissions": permissions})
        else:
            await self.db.users.update_one(
                {"telegram_id": target_id},
                {"$set": {"role": Role.APPROVED.value, "updated_at": now}},
            )
            await self.db.admins.delete_one({"telegram_id": target_id})
            await self.log_activity("admin.revoked", actor_id, target_id, {})
        return await self.get_user(target_id)

    async def create_admin_login_code(self, telegram_id: int) -> str:
        await self.require_admin_or_owner(telegram_id)
        raw_code = secrets.token_urlsafe(12)
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        await self.db.login_codes.insert_one({
            "telegram_id": telegram_id,
            "code_hash": code_hash,
            "used": False,
            "created_at": now,
            "expires_at": now + timedelta(minutes=5),
        })
        await self.log_activity("admin.login_code_issued", telegram_id, telegram_id, {})
        return raw_code

    async def consume_admin_login_code(self, telegram_id: int, raw_code: str) -> Role:
        code_hash = hashlib.sha256(raw_code.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        doc = await self.db.login_codes.find_one_and_update(
            {"telegram_id": telegram_id, "code_hash": code_hash, "used": False, "expires_at": {"$gt": now}},
            {"$set": {"used": True, "used_at": now}},
        )
        if not doc:
            raise PermissionErrorKodez("Invalid or expired login code.")
        role = await self.require_admin_or_owner(telegram_id)
        await self.log_activity("admin.login_success", telegram_id, telegram_id, {"method": "bot_code"})
        return role
