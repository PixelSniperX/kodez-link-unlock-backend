from __future__ import annotations

from fastapi import Header, HTTPException, Request

from app.security import verify_s2s_request


async def verify_s2s_actor(
    request: Request,
    x_kodez_timestamp: str = Header(..., alias="X-Kodez-Timestamp"),
    x_kodez_signature: str = Header(..., alias="X-Kodez-Signature"),
    x_kodez_actor_id: str = Header(default="", alias="X-Kodez-Actor-Id"),
) -> int:
    settings = request.app.state.settings
    ok = verify_s2s_request(
        secret=settings.BACKEND_API_SECRET,
        method=request.method,
        path=request.url.path,
        timestamp=x_kodez_timestamp,
        signature=x_kodez_signature,
        actor_id=x_kodez_actor_id,
    )
    if not ok:
        raise HTTPException(status_code=401, detail="Invalid server-to-server signature.")
    if not x_kodez_actor_id.isdigit():
        raise HTTPException(status_code=401, detail="Valid actor Telegram ID required.")
    return int(x_kodez_actor_id)


async def verify_s2s_service_only(
    request: Request,
    x_kodez_timestamp: str = Header(..., alias="X-Kodez-Timestamp"),
    x_kodez_signature: str = Header(..., alias="X-Kodez-Signature"),
) -> bool:
    settings = request.app.state.settings
    if not verify_s2s_request(
        settings.BACKEND_API_SECRET,
        request.method,
        request.url.path,
        x_kodez_timestamp,
        x_kodez_signature,
        "",
    ):
        raise HTTPException(status_code=401, detail="Unauthorized service call.")
    return True
