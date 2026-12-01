from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
import time
from collections import defaultdict, deque
from typing import Any, Optional
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
}


class URLValidationError(ValueError):
    pass


def validate_destination_url(raw_url: str, own_hosts: Optional[set[str]] = None) -> str:
    """Strict URL validation preventing XSS schemes, SSRF/local targets, and open-redirect loops."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")
    url = raw_url.strip()
    if not url or len(url) > 2048:
        raise URLValidationError("URL must be between 1 and 2048 characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        raise URLValidationError("URL contains invalid whitespace or control characters.")

    parsed = urlparse(url)
    if (parsed.scheme or "").lower() not in ALLOWED_SCHEMES:
        raise URLValidationError("Only http:// and https:// URLs are permitted.")
    if not parsed.netloc or not parsed.hostname:
        raise URLValidationError("URL must contain a valid hostname.")
    if parsed.username or parsed.password:
        raise URLValidationError("URLs containing embedded credentials are not allowed.")

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname in BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        raise URLValidationError("Local and internal hostnames are not permitted.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise URLValidationError("Private or non-routable IP addresses are not permitted.")
    except ValueError:
        if "." not in hostname or hostname.startswith(".") or ".." in hostname:
            raise URLValidationError("URL must include a valid public domain name.")

    if own_hosts and hostname in {h.lower() for h in own_hosts}:
        raise URLValidationError("Self-referential KODEZ URLs cannot be shortened.")

    return url


def generate_secure_token(num_bytes: int = 24) -> str:
    return secrets.token_urlsafe(num_bytes)


def generate_public_id() -> str:
    return f"kz_{secrets.token_urlsafe(9)}"


def sign_flow_proof(secret: str, public_id: str, stage: int, ttl_seconds: int = 900) -> str:
    """Stateless HMAC-SHA256 stage-completion proof preventing URL-parameter stage bypass."""
    exp = int(time.time()) + ttl_seconds
    payload = f"{public_id}:{stage}:{exp}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_flow_proof(secret: str, token: Optional[str], expected_public_id: str, min_stage: int) -> bool:
    if not token or not isinstance(token, str):
        return False
    parts = token.split(":")
    if len(parts) != 4:
        return False
    public_id, stage_str, exp_str, provided_sig = parts
    if public_id != expected_public_id:
        return False
    try:
        stage, exp = int(stage_str), int(exp_str)
    except ValueError:
        return False
    if stage < min_stage or int(time.time()) > exp:
        return False
    payload = f"{public_id}:{stage}:{exp}"
    expected_sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_sig, provided_sig)


def sign_s2s_request(secret: str, method: str, path: str, timestamp: str, actor_id: str = "") -> str:
    canonical = f"{method.upper()}\n{path}\n{timestamp}\n{actor_id}"
    return hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_s2s_request(
    secret: str,
    method: str,
    path: str,
    timestamp: str,
    signature: str,
    actor_id: str = "",
    max_skew: int = 300,
) -> bool:
    if not timestamp or not signature:
        return False
    try:
        if abs(int(time.time()) - int(timestamp)) > max_skew:
            return False
    except ValueError:
        return False
    expected = sign_s2s_request(secret, method, path, timestamp, actor_id)
    return hmac.compare_digest(expected, signature)


def verify_telegram_login_widget(bot_token: str, auth_data: dict[str, Any], max_age: int = 86400) -> bool:
    if not bot_token or not isinstance(auth_data, dict):
        return False
    check_hash, auth_date = auth_data.get("hash"), auth_data.get("auth_date")
    if not check_hash or not auth_date:
        return False
    try:
        if abs(int(time.time()) - int(auth_date)) > max_age:
            return False
    except (TypeError, ValueError):
        return False
    pairs = sorted(f"{k}={v}" for k, v in auth_data.items() if k != "hash" and v is not None)
    secret_key = hashlib.sha256(bot_token.encode("utf-8")).digest()
    computed = hmac.new(secret_key, "\n".join(pairs).encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(computed, str(check_hash))


class SlidingWindowRateLimiter:
    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now: Optional[float] = None) -> tuple[bool, int]:
        t = now if now is not None else time.monotonic()
        cutoff = t - self.window_seconds
        bucket = self._buckets[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False, 0
        bucket.append(t)
        return True, self.max_requests - len(bucket)
