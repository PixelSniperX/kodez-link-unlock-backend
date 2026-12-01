from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Role(str, Enum):
    OWNER = "OWNER"
    ADMIN = "ADMIN"
    APPROVED = "APPROVED"
    FREE = "FREE"
    UNAUTHORIZED = "UNAUTHORIZED"


class UserStatus(str, Enum):
    ACTIVE = "active"
    DISABLED = "disabled"
    REVOKED = "revoked"


class FlowType(str, Enum):
    FREE = "free"
    APPROVED = "approved"
    LEGACY = "legacy"


class LinkStatus(str, Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    USED = "used"


class CreateLinkRequest(BaseModel):
    original_url: str = Field(..., min_length=1, max_length=2048)
    ttl_days: Optional[int] = Field(default=None, ge=1, le=365)
    single_use: Optional[bool] = Field(default=None)


class ContinueLinkRequest(BaseModel):
    flow_proof: Optional[str] = Field(default=None, max_length=1024)


class AdminActionRequest(BaseModel):
    reason: Optional[str] = Field(default=None, max_length=300)


class AdminGrantRequest(BaseModel):
    permissions: list[str] = Field(
        default_factory=lambda: ["users:read", "users:approve", "links:read", "links:revoke", "stats:read"]
    )


class AdminSettingRequest(BaseModel):
    key: str = Field(..., min_length=1, max_length=64)
    value: Any


class AdminLoginRequest(BaseModel):
    telegram_id: Optional[int] = None
    login_code: Optional[str] = Field(default=None, max_length=64)
    telegram_auth: Optional[dict[str, Any]] = None


class QuotaStatus(BaseModel):
    telegram_id: int
    role: Role
    date: str
    timezone: str
    used: int
    limit: Optional[int]
    remaining: Optional[int]
    unlimited: bool
