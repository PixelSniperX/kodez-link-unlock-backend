from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.deps import verify_s2s_actor, verify_s2s_service_only
from app.config import get_settings
from app.database import Database
from app.logging_config import configure_logging
from app.models import (
    AdminActionRequest,
    AdminGrantRequest,
    AdminLoginRequest,
    AdminSettingRequest,
    ContinueLinkRequest,
    CreateLinkRequest,
)
from app.security import SlidingWindowRateLimiter, URLValidationError, verify_telegram_login_widget
from app.services.admin_service import AdminService
from app.services.link_service import LinkError, LinkService
from app.services.quota_service import QuotaExceededError, QuotaService
from app.services.user_service import PermissionErrorKodez, UserService

logger = logging.getLogger("kodez.api")


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    settings.validate_production_secrets()

    db = Database(settings)
    user_service = UserService(db, settings)
    quota_service = QuotaService(db, settings)
    link_service = LinkService(db, settings, user_service, quota_service)
    admin_service = AdminService(db, settings, user_service, quota_service)
    limiter = SlidingWindowRateLimiter(max_requests=settings.RATE_LIMIT_PER_MINUTE, window_seconds=60)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await db.connect()
        await db.ensure_indexes()
        await user_service.ensure_owner_seeded()
        yield
        await db.close()

    app = FastAPI(
        title="KODEZ Link-Unlock API",
        docs_url=None if settings.APP_ENV == "production" else "/docs",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Kodez-Flow-Proof"],
    )

    @app.middleware("http")
    async def security_and_rate_limit_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > settings.API_MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Request payload too large."})
        client_ip = request.headers.get(
            "x-forwarded-for", request.client.host if request.client else "unknown"
        ).split(",")[0].strip()
        allowed, remaining = limiter.allow(client_ip)
        if not allowed:
            return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again shortly."})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    @app.exception_handler(LinkError)
    async def link_error_handler(_, exc: LinkError):
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.code, "detail": exc.message, "redirect_url": exc.redirect_url},
        )

    @app.exception_handler(PermissionErrorKodez)
    async def perm_error_handler(_, exc: PermissionErrorKodez):
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(URLValidationError)
    async def url_error_handler(_, exc: URLValidationError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    @app.exception_handler(QuotaExceededError)
    async def quota_error_handler(_, exc: QuotaExceededError):
        return JSONResponse(status_code=429, content={"detail": str(exc), "used": exc.used, "limit": exc.limit})

    # ---------- PUBLIC ENDPOINTS ----------
    @app.get("/health")
    async def health():
        db_ok = await db.ping()
        return JSONResponse(
            status_code=200 if db_ok else 503,
            content={"status": "ok" if db_ok else "degraded", "service": "kodez-link-unlock-api"},
        )

    @app.get("/api/public/config")
    async def public_config():
        limit = await quota_service.get_daily_limit()
        return {
            "brand": "KODEZ Link-Unlock",
            "tagline": "Build. Automate. Scale.",
            "bot_username": settings.BOT_USERNAME,
            "free_daily_limit": limit,
            "timezone": settings.TIMEZONE,
        }

    @app.get("/api/links/{token}")
    async def inspect_link(token: str, request: Request):
        flow_proof = request.headers.get("x-kodez-flow-proof")
        return await link_service.inspect_token(token, flow_proof=flow_proof)

    @app.post("/api/links/{token}/continue")
    async def continue_link(token: str, payload: ContinueLinkRequest, request: Request):
        flow_proof = payload.flow_proof or request.headers.get("x-kodez-flow-proof")
        return await link_service.continue_token(token, flow_proof=flow_proof)

    # ---------- AUTHENTICATED USER ENDPOINTS ----------
    @app.get("/api/me")
    async def get_me(actor_id: int = Depends(verify_s2s_actor)):
        user = await user_service.get_user(actor_id)
        role, status = await user_service.get_effective_role(actor_id)
        quota = await quota_service.get_quota_status(actor_id, role)
        return {
            "telegram_id": actor_id,
            "role": role.value,
            "status": status.value,
            "user": {k: v for k, v in (user or {}).items() if k != "_id"},
            "quota": quota.model_dump(),
        }

    @app.get("/api/me/usage")
    async def get_my_usage(actor_id: int = Depends(verify_s2s_actor)):
        role, _ = await user_service.get_effective_role(actor_id)
        return (await quota_service.get_quota_status(actor_id, role)).model_dump()

    @app.post("/api/links")
    async def create_link_api(body: CreateLinkRequest, actor_id: int = Depends(verify_s2s_actor)):
        return await link_service.create_link(actor_id, body.original_url, body.ttl_days, body.single_use, source="api")

    # ---------- ADMIN AUTH & DASHBOARD ENDPOINTS ----------
    @app.post("/api/admin/auth/verify")
    async def admin_verify(body: AdminLoginRequest, _: bool = Depends(verify_s2s_service_only)):
        if body.telegram_auth:
            if not verify_telegram_login_widget(settings.BOT_TOKEN, body.telegram_auth):
                raise HTTPException(status_code=401, detail="Invalid Telegram login signature.")
            tid = int(body.telegram_auth["id"])
            role = await user_service.require_admin_or_owner(tid)
            await user_service.log_activity("admin.login_success", tid, tid, {"method": "telegram_widget"})
            return {"telegram_id": tid, "role": role.value}
        if body.telegram_id and body.login_code:
            role = await user_service.consume_admin_login_code(body.telegram_id, body.login_code)
            return {"telegram_id": body.telegram_id, "role": role.value}
        raise HTTPException(status_code=400, detail="Provide Telegram auth payload or bot login code.")

    @app.get("/api/admin/overview")
    async def admin_overview(actor_id: int = Depends(verify_s2s_actor)):
        return await admin_service.get_overview(actor_id)

    @app.get("/api/admin/users")
    async def admin_users(
        search: str | None = Query(default=None),
        role: str | None = Query(default=None),
        page: int = Query(default=1, ge=1),
        limit: int = Query(default=25, ge=1, le=100),
        actor_id: int = Depends(verify_s2s_actor),
    ):
        return await admin_service.list_users(actor_id, search=search, role=role, page=page, limit=limit)

    @app.post("/api/admin/users/{telegram_id}/approve")
    async def admin_approve_user(
        telegram_id: int, body: AdminActionRequest, actor_id: int = Depends(verify_s2s_actor)
    ):
        res = await user_service.approve_user(actor_id, telegram_id, reason=body.reason)
        res.pop("_id", None)
        return res

    @app.post("/api/admin/users/{telegram_id}/revoke")
    async def admin_revoke_user(
        telegram_id: int,
        body: AdminActionRequest,
        disable: bool = Query(default=False),
        actor_id: int = Depends(verify_s2s_actor),
    ):
        res = await user_service.revoke_user(actor_id, telegram_id, disable_completely=disable, reason=body.reason)
        res.pop("_id", None)
        return res

    @app.post("/api/admin/users/{telegram_id}/admin")
    async def admin_set_admin(
        telegram_id: int,
        body: AdminGrantRequest,
        grant: bool = Query(default=True),
        actor_id: int = Depends(verify_s2s_actor),
    ):
        res = await user_service.set_admin_role(actor_id, telegram_id, grant=grant, permissions=body.permissions)
        res.pop("_id", None)
        return res

    @app.get("/api/admin/links")
    async def admin_links(
        search: str | None = Query(default=None),
        status: str | None = Query(default=None),
        page: int = Query(default=1, ge=1),
        limit: int = Query(default=25, ge=1, le=100),
        actor_id: int = Depends(verify_s2s_actor),
    ):
        return await admin_service.list_links(actor_id, search=search, status=status, page=page, limit=limit)

    @app.post("/api/admin/links/{link_id}/revoke")
    async def admin_revoke_link(link_id: str, body: AdminActionRequest, actor_id: int = Depends(verify_s2s_actor)):
        res = await link_service.revoke_link(actor_id, link_id, reason=body.reason)
        res.pop("_id", None)
        return res

    @app.get("/api/admin/activity")
    async def admin_activity(limit: int = Query(default=50, ge=1, le=200), actor_id: int = Depends(verify_s2s_actor)):
        return {"items": await admin_service.list_activity(actor_id, limit=limit)}

    @app.get("/api/admin/settings")
    async def admin_get_settings(actor_id: int = Depends(verify_s2s_actor)):
        return {"items": await admin_service.get_settings(actor_id)}

    @app.post("/api/admin/settings")
    async def admin_update_setting(body: AdminSettingRequest, actor_id: int = Depends(verify_s2s_actor)):
        return await admin_service.update_setting(actor_id, body.key, body.value)

    @app.get("/api/admin/status")
    async def admin_status(actor_id: int = Depends(verify_s2s_actor)):
        return await admin_service.get_system_status(actor_id)

    return app


app = create_app()
