from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, Optional

from pymongo.errors import DuplicateKeyError

from app.config import Settings
from app.database import Database
from app.models import QuotaStatus, Role


class QuotaExceededError(Exception):
    def __init__(self, used: int, limit: int):
        self.used = used
        self.limit = limit
        super().__init__(
            f"You have reached today's free link-generation limit ({used}/{limit}). "
            "Please try again after midnight Sri Lanka time."
        )


class QuotaService:
    """Enforces 5 links / Sri Lankan calendar day atomically with compensating rollback."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        now_provider: Optional[Callable[[], datetime]] = None,
    ):
        self.db = db
        self.settings = settings
        self._now_provider = now_provider or (lambda: datetime.now(timezone.utc))

    def current_utc(self) -> datetime:
        return self._now_provider()

    def current_local_date(self) -> str:
        return self.current_utc().astimezone(self.settings.tz).strftime("%Y-%m-%d")

    async def get_daily_limit(self) -> int:
        doc = await self.db.settings_col.find_one({"key": "free_daily_limit"})
        if doc and isinstance(doc.get("value"), int) and doc["value"] >= 1:
            return doc["value"]
        return self.settings.FREE_DAILY_LIMIT

    async def get_quota_status(self, telegram_id: int, role: Role) -> QuotaStatus:
        today = self.current_local_date()
        doc = await self.db.daily_usage.find_one({"telegram_id": telegram_id, "date": today})
        used = int(doc.get("successful_generations", 0)) if doc else 0
        unlimited = role in {Role.OWNER, Role.ADMIN, Role.APPROVED}
        if unlimited:
            return QuotaStatus(
                telegram_id=telegram_id,
                role=role,
                date=today,
                timezone=self.settings.TIMEZONE,
                used=used,
                limit=None,
                remaining=None,
                unlimited=True,
            )
        limit = await self.get_daily_limit() if role == Role.FREE else 0
        remaining = max(0, limit - used)
        return QuotaStatus(
            telegram_id=telegram_id,
            role=role,
            date=today,
            timezone=self.settings.TIMEZONE,
            used=used,
            limit=limit,
            remaining=remaining,
            unlimited=False,
        )

    async def reserve_free_slot(self, telegram_id: int) -> tuple[str, int, int]:
        """Atomically reserve 1 daily slot. Concurrency-safe without allowing >5 generations."""
        limit = await self.get_daily_limit()
        today = self.current_local_date()
        now = self.current_utc()

        # Attempt atomic conditional increment on existing daily document
        res = await self.db.daily_usage.update_one(
            {"telegram_id": telegram_id, "date": today, "successful_generations": {"$lt": limit}},
            {"$inc": {"successful_generations": 1}, "$set": {"updated_at": now, "timezone": self.settings.TIMEZONE}},
        )
        if res.modified_count == 1:
            doc = await self.db.daily_usage.find_one({"telegram_id": telegram_id, "date": today})
            return today, int(doc["successful_generations"]), limit

        # Either document doesn't exist yet OR user already hit limit
        existing = await self.db.daily_usage.find_one({"telegram_id": telegram_id, "date": today})
        if existing is not None:
            raise QuotaExceededError(int(existing.get("successful_generations", limit)), limit)

        # First generation today: atomic unique-index insert; handle concurrent race via retry
        try:
            await self.db.daily_usage.insert_one({
                "telegram_id": telegram_id,
                "date": today,
                "timezone": self.settings.TIMEZONE,
                "successful_generations": 1,
                "updated_at": now,
            })
            return today, 1, limit
        except DuplicateKeyError:
            # Another concurrent request inserted the row first; retry conditional increment once
            retry = await self.db.daily_usage.update_one(
                {"telegram_id": telegram_id, "date": today, "successful_generations": {"$lt": limit}},
                {"$inc": {"successful_generations": 1}, "$set": {"updated_at": now}},
            )
            if retry.modified_count == 1:
                doc = await self.db.daily_usage.find_one({"telegram_id": telegram_id, "date": today})
                return today, int(doc["successful_generations"]), limit
            doc = await self.db.daily_usage.find_one({"telegram_id": telegram_id, "date": today})
            raise QuotaExceededError(int(doc.get("successful_generations", limit)), limit)

    async def release_free_slot(self, telegram_id: int, date_str: str) -> None:
        """Compensating rollback if link insertion fails after quota reservation."""
        await self.db.daily_usage.update_one(
            {"telegram_id": telegram_id, "date": date_str, "successful_generations": {"$gt": 0}},
            {"$inc": {"successful_generations": -1}, "$set": {"updated_at": self.current_utc()}},
        )
