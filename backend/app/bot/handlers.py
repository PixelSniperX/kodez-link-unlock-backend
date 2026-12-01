from __future__ import annotations

import asyncio
import logging

from telegram import Update
from telegram.ext import ContextTypes

from app.config import Settings
from app.database import Database
from app.models import Role, UserStatus
from app.security import SlidingWindowRateLimiter, URLValidationError
from app.services.admin_service import AdminService
from app.services.link_service import LinkService
from app.services.quota_service import QuotaExceededError, QuotaService
from app.services.user_service import PermissionErrorKodez, UserService

logger = logging.getLogger("kodez.bot.handlers")


class BotHandlers:
    def __init__(
        self,
        settings: Settings,
        db: Database,
        user_service: UserService,
        quota_service: QuotaService,
        link_service: LinkService,
        admin_service: AdminService,
    ):
        self.settings = settings
        self.db = db
        self.user_service = user_service
        self.quota_service = quota_service
        self.link_service = link_service
        self.admin_service = admin_service
        self.rate_limiter = SlidingWindowRateLimiter(max_requests=15, window_seconds=60)

    async def _register_actor(self, update: Update):
        u = update.effective_user
        await self.user_service.upsert_telegram_user(u.id, u.username, u.first_name)
        return await self.user_service.get_effective_role(u.id)

    async def cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role, status = await self._register_actor(update)
        quota = await self.quota_service.get_quota_status(update.effective_user.id, role)
        if role == Role.UNAUTHORIZED or status != UserStatus.ACTIVE:
            await update.message.reply_text("Access denied. Your account is currently restricted from generating links.")
            return
        tier_line = (
            "Tier: Approved (Unlimited daily links, direct unlock flow)"
            if quota.unlimited
            else f"Tier: Free\nFree links remaining today: {quota.remaining}/{quota.limit} (Resets 00:00 Sri Lanka time)"
        )
        await update.message.reply_text(
            f"Welcome to KODEZ Link-Unlock\nBuild. Automate. Scale.\n\n"
            f"{tier_line}\n\n"
            f"Send any valid http:// or https:// URL to generate a protected link.\n"
            f"Website: {self.settings.PUBLIC_SITE_URL}\n"
            f"Use /help to view available commands."
        )

    async def cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role, _ = await self._register_actor(update)
        lines = [
            "KODEZ Link-Unlock Commands:",
            "/start — Welcome & account summary",
            "/status — View your tier and daily quota",
            "/stats — View your usage statistics",
            "/about — About KODEZ Link-Unlock",
            "",
            "Simply paste a valid URL to generate a link.",
        ]
        # Never expose owner/admin commands to ordinary users
        if role in {Role.OWNER, Role.ADMIN}:
            lines += [
                "",
                "Admin Commands:",
                "/approve <USER_ID> — Grant unlimited Approved tier",
                "/revoke <USER_ID> [disable] — Revoke approval or disable user",
                "/users — List recent users",
                "/broadcast <message> — Broadcast to active users (confirm with CONFIRM:)",
                "/adminlogin — Generate a 5-minute single-use web dashboard login code",
            ]
        await update.message.reply_text("\n".join(lines))

    async def cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role, status = await self._register_actor(update)
        quota = await self.quota_service.get_quota_status(update.effective_user.id, role)
        if role == Role.UNAUTHORIZED:
            await update.message.reply_text("Status: Unauthorized (Link generation disabled).")
            return
        if quota.unlimited:
            await update.message.reply_text(
                f"Account Tier: {role.value}\nDaily Quota: Unlimited\nFlow: Direct User Open -> Unlock"
            )
        else:
            await update.message.reply_text(
                f"Account Tier: FREE\n"
                f"Free links remaining today: {quota.remaining}/{quota.limit}\n"
                f"Quota Date ({quota.timezone}): {quota.date}\n"
                f"Resets at 00:00 Sri Lanka time."
            )

    async def cmd_stats(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        role, _ = await self._register_actor(update)
        uid = update.effective_user.id
        if role in {Role.OWNER, Role.ADMIN}:
            ov = await self.admin_service.get_overview(uid)
            c = ov["cards"]
            await update.message.reply_text(
                f"KODEZ System Statistics ({ov['date']} {ov['timezone']})\n"
                f"Total Users: {c['total_users']} (Free: {c['free_users']} | Approved+: {c['approved_users']})\n"
                f"Total Links: {c['total_links']} (Today: {c['links_today']})\n"
                f"Active Links: {c['active_links']} | Expired: {c['expired_links']}"
            )
            return
        my_links = await self.db.links.count_documents({"creator_telegram_id": uid})
        quota = await self.quota_service.get_quota_status(uid, role)
        quota_str = "Unlimited" if quota.unlimited else f"{quota.remaining}/{quota.limit} remaining today"
        await update.message.reply_text(f"Your KODEZ Stats\nTotal Links Created: {my_links}\nDaily Quota: {quota_str}")

    async def cmd_about(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        await self._register_actor(update)
        await update.message.reply_text(
            f"KODEZ Link-Unlock — Build. Automate. Scale.\n\n"
            f"Free Tier: {self.settings.FREE_DAILY_LIMIT} links per Sri Lankan calendar day with KODEZ intermediate step.\n"
            f"Approved Tier: Unlimited links with direct unlock flow.\n"
            f"Web Portal: {self.settings.PUBLIC_SITE_URL}/about"
        )

    async def cmd_approve(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        uid = update.effective_user.id
        if not context.args or not context.args[0].isdigit():
            await update.message.reply_text("Usage: /approve <USER_ID>")
            return
        target_id = int(context.args[0])
        try:
            await self.user_service.approve_user(uid, target_id, reason="telegram_cmd")
            await update.message.reply_text(f"User {target_id} is now APPROVED (unlimited link generation).")
        except PermissionErrorKodez as exc:
            await update.message.reply_text(str(exc))

    async def cmd_revoke(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        uid = update.effective_user.id
        if not context.args or not context.args[0].isdigit():
            await update.message.reply_text("Usage: /revoke <USER_ID> [disable]")
            return
        target_id = int(context.args[0])
        disable = len(context.args) > 1 and context.args[1].lower() == "disable"
        try:
            await self.user_service.revoke_user(uid, target_id, disable_completely=disable, reason="telegram_cmd")
            msg = (
                f"User {target_id} has been disabled (UNAUTHORIZED)."
                if disable
                else f"Approval revoked for {target_id} (reverted to FREE)."
            )
            await update.message.reply_text(msg)
        except (PermissionErrorKodez, ValueError) as exc:
            await update.message.reply_text(str(exc))

    # --- Completed from truncated snippet ---
    async def cmd_users(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        try:
            res = await self.admin_service.list_users(update.effective_user.id, page=1, limit=20)
            lines = [f"Recent Users (showing {len(res['items'])} of {res['total']}):"]
            for u in res["items"]:
                uname = f"@{u['username']}" if u.get("username") else (u.get("first_name") or "Unknown")
                lines.append(
                    f"- {u['telegram_id']} ({uname}) | {u.get('role')} | {u.get('status')} | today: {u.get('today_usage', 0)}"
                )
            await update.message.reply_text("\n".join(lines))
        except PermissionErrorKodez as exc:
            await update.message.reply_text(str(exc))

    async def cmd_broadcast(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        uid = update.effective_user.id
        try:
            await self.user_service.require_admin_or_owner(uid)
        except PermissionErrorKodez as exc:
            await update.message.reply_text(str(exc))
            return

        raw = " ".join(context.args).strip() if context.args else ""
        if not raw:
            await update.message.reply_text("Usage: /broadcast CONFIRM:<message>")
            return
        if not raw.startswith("CONFIRM:"):
            await update.message.reply_text("Safety check: prefix your message with CONFIRM: to send to all active users.")
            return

        message_text = raw[len("CONFIRM:"):].strip()
        if not message_text:
            await update.message.reply_text("Broadcast message cannot be empty.")
            return

        users = await self.db.users.find({"status": UserStatus.ACTIVE.value}).to_list(length=10000)
        sent, failed = 0, 0
        for u in users:
            try:
                await context.bot.send_message(chat_id=u["telegram_id"], text=message_text)
                sent += 1
            except Exception:
                failed += 1
            await asyncio.sleep(0.05)

        await self.user_service.log_activity("admin.broadcast", uid, None, {"sent": sent, "failed": failed})
        await update.message.reply_text(f"Broadcast complete. Sent: {sent}, Failed: {failed}.")

    async def cmd_adminlogin(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        uid = update.effective_user.id
        try:
            code = await self.user_service.create_admin_login_code(uid)
            await update.message.reply_text(
                f"Single-use Admin Login Code (expires in 5 minutes):\n{code}\n\n"
                f"Telegram ID: {uid}\n"
                f"Dashboard: {self.settings.PUBLIC_SITE_URL}/admin/login"
            )
        except PermissionErrorKodez as exc:
            await update.message.reply_text(str(exc))

    async def handle_url_message(self, update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
        if not update.message or not update.message.text:
            return
        await self._register_actor(update)
        uid = update.effective_user.id
        allowed, _ = self.rate_limiter.allow(str(uid))
        if not allowed:
            await update.message.reply_text("Rate limit exceeded. Please wait a moment before sending another link.")
            return

        raw_url = update.message.text.strip()
        try:
            result = await self.link_service.create_link(uid, raw_url, source="telegram")
            quota = result["quota"]
            quota_note = (
                "Quota: Unlimited"
                if quota["unlimited"]
                else f"Free links remaining today: {quota['remaining']}/{quota['limit']}"
            )
            await update.message.reply_text(
                f"Protected Link Ready:\n{result['user_open_url']}\n\n"
                f"Link ID: {result['public_id']}\n"
                f"Flow: {result['flow_type'].upper()}\n"
                f"{quota_note}"
            )
        except (URLValidationError, QuotaExceededError, PermissionErrorKodez) as exc:
            await update.message.reply_text(str(exc))

    async def handle_error(self, update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
        logger.exception("Unhandled Telegram bot error", exc_info=context.error)
