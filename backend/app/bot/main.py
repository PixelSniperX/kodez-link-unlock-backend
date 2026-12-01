from __future__ import annotations

import asyncio
import fcntl
import logging
import sys
from pathlib import Path

from telegram.ext import Application, CommandHandler, MessageHandler, filters

from app.bot.handlers import BotHandlers
from app.config import get_settings
from app.database import Database
from app.logging_config import configure_logging
from app.services.admin_service import AdminService
from app.services.link_service import LinkService
from app.services.quota_service import QuotaService
from app.services.user_service import UserService

logger = logging.getLogger("kodez.bot")
LOCK_FILE = Path("/tmp/kodez_link_unlock_bot.lock")


def acquire_single_instance_lock():
    fp = open(LOCK_FILE, "w")
    try:
        fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        logger.error("Another Telegram bot polling instance is already active. Exiting.")
        sys.exit(1)
    return fp


def main() -> None:
    settings = get_settings()
    configure_logging(settings.LOG_LEVEL)
    settings.validate_production_secrets()
    lock_fp = acquire_single_instance_lock()

    db = Database(settings)
    user_service = UserService(db, settings)
    quota_service = QuotaService(db, settings)
    link_service = LinkService(db, settings, user_service, quota_service)
    admin_service = AdminService(db, settings, user_service, quota_service)
    handlers = BotHandlers(settings, db, user_service, quota_service, link_service, admin_service)

    async def post_init(app: Application) -> None:
        await db.connect()
        await db.ensure_indexes()
        await user_service.ensure_owner_seeded()
        logger.info("KODEZ Link-Unlock Bot initialized.")

    async def post_shutdown(app: Application) -> None:
        await db.close()
        lock_fp.close()

    application = (
        Application.builder()
        .token(settings.BOT_TOKEN)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    # Public commands
    application.add_handler(CommandHandler("start", handlers.cmd_start))
    application.add_handler(CommandHandler("help", handlers.cmd_help))
    application.add_handler(CommandHandler("status", handlers.cmd_status))
    application.add_handler(CommandHandler("stats", handlers.cmd_stats))
    application.add_handler(CommandHandler("about", handlers.cmd_about))

    # Privileged commands (verified centrally in MongoDB on every invocation)
    application.add_handler(CommandHandler("approve", handlers.cmd_approve))
    application.add_handler(CommandHandler("revoke", handlers.cmd_revoke))
    application.add_handler(CommandHandler("users", handlers.cmd_users))
    application.add_handler(CommandHandler("broadcast", handlers.cmd_broadcast))
    application.add_handler(CommandHandler("adminlogin", handlers.cmd_adminlogin))

    # URL submission handler
    application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handlers.handle_url_message))
    application.add_error_handler(handlers.handle_error)

    application.run_polling(drop_pending_updates=False)


if __name__ == "__main__":
    main()
