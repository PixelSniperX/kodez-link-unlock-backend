from __future__ import annotations

import logging
from typing import Any

from motor.motor_asyncio import AsyncIOMotorClient

from app.config import Settings

logger = logging.getLogger("kodez.database")


class Database:
    def __init__(self, settings: Settings, client: Any = None, db: Any = None):
        self.settings = settings
        self._client = client
        self._db = db

    async def connect(self) -> None:
        if self._db is not None:
            return
        self._client = AsyncIOMotorClient(
            self.settings.MONGODB_URI,
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000,
            uuidRepresentation="standard",
        )
        self._db = self._client[self.settings.MONGODB_DATABASE]
        await self._client.admin.command("ping")
        logger.info("Connected to MongoDB '%s'", self.settings.MONGODB_DATABASE)

    async def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None
            self._db = None

    @property
    def db(self) -> Any:
        if self._db is None:
            raise RuntimeError("Database not connected")
        return self._db

    @property
    def users(self) -> Any:
        return self.db["users"]

    @property
    def links(self) -> Any:
        return self.db["links"]

    @property
    def daily_usage(self) -> Any:
        return self.db["daily_usage"]

    @property
    def settings_col(self) -> Any:
        return self.db["settings"]

    @property
    def admins(self) -> Any:
        return self.db["admins"]

    @property
    def activity_logs(self) -> Any:
        return self.db["activity_logs"]

    @property
    def login_codes(self) -> Any:
        return self.db["admin_login_codes"]

    async def ping(self) -> bool:
        try:
            await self._client.admin.command("ping")
            return True
        except Exception as exc:
            logger.error("MongoDB ping failed: %s", exc)
            return False

    async def ensure_indexes(self) -> None:
        await self.users.create_index("telegram_id", unique=True, name="idx_users_telegram_id")
        await self.users.create_index("username", sparse=True, name="idx_users_username")
        await self.users.create_index([("role", 1), ("status", 1)], name="idx_users_role_status")
        await self.users.create_index("created_at", name="idx_users_created_at")

        await self.links.create_index("public_id", unique=True, name="idx_links_public_id")
        await self.links.create_index("user_open_token", unique=True, sparse=True, name="idx_links_user_open")
        await self.links.create_index("kodez_open_token", unique=True, sparse=True, name="idx_links_kodez_open")
        await self.links.create_index("unlock_token", unique=True, name="idx_links_unlock")
        await self.links.create_index("legacy_token", unique=True, sparse=True, name="idx_links_legacy")
        await self.links.create_index("creator_telegram_id", name="idx_links_creator")
        await self.links.create_index([("created_at", -1)], name="idx_links_created_desc")
        await self.links.create_index("expires_at", sparse=True, name="idx_links_expires")

        await self.daily_usage.create_index(
            [("telegram_id", 1), ("date", 1)], unique=True, name="idx_daily_usage_user_date"
        )
        await self.daily_usage.create_index("date", name="idx_daily_usage_date")

        await self.settings_col.create_index("key", unique=True, name="idx_settings_key")
        await self.admins.create_index("telegram_id", unique=True, name="idx_admins_telegram_id")

        await self.activity_logs.create_index([("timestamp", -1)], name="idx_activity_ts_desc")
        await self.activity_logs.create_index("actor_telegram_id", name="idx_activity_actor")

        await self.login_codes.create_index("code_hash", unique=True, name="idx_login_code_hash")
        await self.login_codes.create_index("expires_at", expireAfterSeconds=0, name="idx_login_code_ttl")
