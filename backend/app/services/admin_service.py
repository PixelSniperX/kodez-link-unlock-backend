from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from app.config import Settings
from app.database import Database
from app.models import LinkStatus, Role
from app.services.quota_service import QuotaService
from app.services.user_service import UserService


class AdminService:
    def __init__(self, db: Database, settings: Settings, user_service: UserService, quota_service: QuotaService):
        self.db = db
        self.settings = settings
        self.user_service = user_service
        self.quota_service = quota_service

    async def get_overview(self, actor_id: int) -> dict[str, Any]:
        await self.user_service.require_admin_or_owner(actor_id)
        now_utc = self.quota_service.current_utc()
        today_local = self.quota_service.current_local_date()
        start_local = datetime.now(self.settings.tz).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)

        total_users = await self.db.users.count_documents({})
        free_users = await self.db.users.count_documents({"role": Role.FREE.value})
        approved_users = await self.db.users.count_documents(
            {"role": {"$in": [Role.APPROVED.value, Role.ADMIN.value, Role.OWNER.value]}}
        )
        total_links = await self.db.links.count_documents({})
        links_today = await self.db.links.count_documents({"created_at": {"$gte": start_local}})
        active_links = await self.db.links.count_documents({
            "status": LinkStatus.ACTIVE.value,
            "$or": [{"expires_at": None}, {"expires_at": {"$gt": now_utc}}],
        })
        expired_links = await self.db.links.count_documents({
            "$or": [{"status": LinkStatus.EXPIRED.value}, {"expires_at": {"$lte": now_utc}}]
        })
        free_links_total = await self.db.links.count_documents({"flow_type": "free"})
        approved_links_total = await self.db.links.count_documents({"flow_type": "approved"})

        # Last 14 days daily usage series (Asia/Colombo)
        daily_series = []
        for offset in range(13, -1, -1):
            d = (now_utc.astimezone(self.settings.tz) - timedelta(days=offset)).strftime("%Y-%m-%d")
            day_docs = await self.db.daily_usage.find({"date": d}).to_list(length=5000)
            free_count = sum(int(x.get("successful_generations", 0)) for x in day_docs)
            daily_series.append({"date": d, "free_generations": free_count, "active_free_users": len(day_docs)})

        today_usage_docs = await self.db.daily_usage.find({"date": today_local}).to_list(length=5000)
        today_free_generations = sum(int(x.get("successful_generations", 0)) for x in today_usage_docs)
        users_at_limit = sum(
            1 for x in today_usage_docs if int(x.get("successful_generations", 0)) >= self.settings.FREE_DAILY_LIMIT
        )

        return {
            "cards": {
                "total_users": total_users,
                "free_users": free_users,
                "approved_users": approved_users,
                "total_links": total_links,
                "links_today": links_today,
                "active_links": active_links,
                "expired_links": expired_links,
                "today_free_generations": today_free_generations,
                "users_at_daily_limit": users_at_limit,
            },
            "split": {"free_links": free_links_total, "approved_links": approved_links_total},
            "daily_series": daily_series,
            "timezone": self.settings.TIMEZONE,
            "date": today_local,
        }

    async def list_users(
        self,
        actor_id: int,
        search: Optional[str] = None,
        role: Optional[str] = None,
        page: int = 1,
        limit: int = 25,
    ) -> dict[str, Any]:
        await self.user_service.require_admin_or_owner(actor_id)
        query: dict[str, Any] = {}
        if role:
            query["role"] = role.upper()
        if search:
            s = search.strip().lstrip("@")
            if s.isdigit():
                query["telegram_id"] = int(s)
            else:
                query["$or"] = [
                    {"username": {"$regex": s, "$options": "i"}},
                    {"first_name": {"$regex": s, "$options": "i"}},
                ]
        skip = max(0, (page - 1) * limit)
        total = await self.db.users.count_documents(query)
        rows = await self.db.users.find(query).sort("created_at", -1).skip(skip).limit(limit).to_list(length=limit)
        today = self.quota_service.current_local_date()
        usage_map = {
            u["telegram_id"]: u.get("successful_generations", 0)
            for u in await self.db.daily_usage.find({"date": today}).to_list(length=5000)
        }
        items = []
        for r in rows:
            r.pop("_id", None)
            r["today_usage"] = usage_map.get(r["telegram_id"], 0)
            items.append(r)
        return {"items": items, "total": total, "page": page, "limit": limit}

    async def list_links(
        self,
        actor_id: int,
        search: Optional[str] = None,
        status: Optional[str] = None,
        page: int = 1,
        limit: int = 25,
    ) -> dict[str, Any]:
        await self.user_service.require_admin_or_owner(actor_id)
        query: dict[str, Any] = {}
        if status:
            query["status"] = status.lower()
        if search:
            s = search.strip()
            if s.isdigit():
                query["creator_telegram_id"] = int(s)
            else:
                query["public_id"] = {"$regex": s, "$options": "i"}
        skip = max(0, (page - 1) * limit)
        total = await self.db.links.count_documents(query)
        rows = await self.db.links.find(query).sort("created_at", -1).skip(skip).limit(limit).to_list(length=limit)
        for r in rows:
            r.pop("_id", None)
        return {"items": rows, "total": total, "page": page, "limit": limit}

    async def list_activity(self, actor_id: int, limit: int = 50) -> list[dict[str, Any]]:
        await self.user_service.require_admin_or_owner(actor_id)
        rows = await self.db.activity_logs.find({}).sort("timestamp", -1).limit(limit).to_list(length=limit)
        for r in rows:
            r.pop("_id", None)
        return rows

    async def get_settings(self, actor_id: int) -> list[dict[str, Any]]:
        await self.user_service.require_admin_or_owner(actor_id)
        rows = await self.db.settings_col.find({}).to_list(length=100)
        for r in rows:
            r.pop("_id", None)
        return rows

    async def update_setting(self, actor_id: int, key: str, value: Any) -> dict[str, Any]:
        role = await self.user_service.require_admin_or_owner(actor_id)
        if role != Role.OWNER:
            raise PermissionError("Only the Owner can modify system settings.")
        now = datetime.now(timezone.utc)
        await self.db.settings_col.update_one(
            {"key": key},
            {"$set": {"key": key, "value": value, "updated_at": now, "updated_by": actor_id}},
            upsert=True,
        )
        await self.user_service.log_activity("settings.updated", actor_id, None, {"key": key, "value": value})
        return {"key": key, "value": value, "updated_at": now.isoformat()}

    async def get_system_status(self, actor_id: int) -> dict[str, Any]:
        await self.user_service.require_admin_or_owner(actor_id)
        db_ok = await self.db.ping()
        disk = shutil.disk_usage("/")
        return {
            "database": "healthy" if db_ok else "degraded",
            "disk_used_percent": round((disk.used / disk.total) * 100, 1),
            "timezone": self.settings.TIMEZONE,
            "server_time_utc": datetime.now(timezone.utc).isoformat(),
            "server_time_local": datetime.now(self.settings.tz).isoformat(),
        }
