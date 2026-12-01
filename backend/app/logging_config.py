from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

SECRET_PATTERNS = [
    (re.compile(r"(mongodb\+srv://[^:]+:)([^@]+)(@)", re.IGNORECASE), r"\1***REDACTED***\3"),
    (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"), "***BOT_TOKEN_REDACTED***"),
    (re.compile(r"(Bearer\s+)([A-Za-z0-9._\-+/=]{16,})", re.IGNORECASE), r"\1***TOKEN_REDACTED***"),
]


def redact_secrets(text: str) -> str:
    for pattern, replacement in SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": redact_secrets(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = redact_secrets(self.formatException(record.exc_info))
        for attr in ("event", "actor_id", "path", "status_code"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = val
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler()
    handler.setFormatter(JsonLogFormatter())
    root.handlers = [handler]
    logging.getLogger("httpx").setLevel(logging.WARNING)
