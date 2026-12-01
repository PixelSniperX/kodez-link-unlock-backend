from __future__ import annotations

from functools import lru_cache
from zoneinfo import ZoneInfo

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    APP_ENV: str = Field(default="development")
    LOG_LEVEL: str = Field(default="INFO")
    BOT_TOKEN: str = Field(default="")
    BOT_OWNER_ID: int = Field(default=0)
    BOT_USERNAME: str = Field(default="KodezLinkBot")
    MONGODB_URI: str = Field(default="mongodb://localhost:27017")
    MONGODB_DATABASE: str = Field(default="kodez_link_unlock")
    PUBLIC_SITE_URL: str = Field(default="https://link.kodez.dev")
    PUBLIC_API_URL: str = Field(default="https://api-link.kodez.dev")
    TIMEZONE: str = Field(default="Asia/Colombo")
    FREE_DAILY_LIMIT: int = Field(default=5, ge=1, le=1000)
    DEFAULT_LINK_TTL_DAYS: int = Field(default=30, ge=1, le=3650)
    SINGLE_USE_DEFAULT: bool = Field(default=False)
    FLOW_PROOF_TTL_SECONDS: int = Field(default=900, ge=60, le=86400)
    BACKEND_API_SECRET: str = Field(default="dev-insecure-change-me")
    FLOW_SIGNING_SECRET: str = Field(default="dev-flow-insecure-change-me")
    API_HOST: str = Field(default="127.0.0.1")
    API_PORT: int = Field(default=8000)
    CORS_ALLOWED_ORIGINS: str = Field(default="https://link.kodez.dev")
    RATE_LIMIT_PER_MINUTE: int = Field(default=60, ge=5, le=10000)
    API_MAX_BODY_BYTES: int = Field(default=65536, ge=1024, le=1048576)
    LEGACY_SQLITE_PATH: str = Field(default="links.db")

    @field_validator("PUBLIC_SITE_URL", "PUBLIC_API_URL")
    @classmethod
    def strip_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @field_validator("TIMEZONE")
    @classmethod
    def valid_timezone(cls, v: str) -> str:
        ZoneInfo(v)
        return v

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.TIMEZONE)

    @property
    def cors_origins_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ALLOWED_ORIGINS.split(",") if o.strip()]

    def validate_production_secrets(self) -> None:
        if self.APP_ENV == "production":
            if len(self.BACKEND_API_SECRET) < 32 or "change-me" in self.BACKEND_API_SECRET:
                raise ValueError("BACKEND_API_SECRET must be >=32 random characters in production")
            if len(self.FLOW_SIGNING_SECRET) < 32 or "change-me" in self.FLOW_SIGNING_SECRET:
                raise ValueError("FLOW_SIGNING_SECRET must be >=32 random characters in production")
            if not self.BOT_TOKEN:
                raise ValueError("BOT_TOKEN is required in production")
            if self.BOT_OWNER_ID <= 0:
                raise ValueError("BOT_OWNER_ID must be a positive Telegram user ID")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
