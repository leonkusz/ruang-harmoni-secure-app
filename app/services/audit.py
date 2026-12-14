from __future__ import annotations

from typing import Optional
import logging

from fastapi import Request
from app.database import Session

from app.config import settings
from app.models import AuditLog

logger = logging.getLogger("ruang_harmoni.security")
ALERT_ACTIONS = {"login_failed", "login_rate_limited", "permission_denied", "role_change_attempt", "exception_handled"}


def write_audit(
    session: Session,
    request: Request,
    action: str,
    entity_type: str = "system",
    entity_id: Optional[int] = None,
    actor_id: Optional[int] = None,
    details: Optional[dict] = None,
) -> None:
    if settings.mode == "vulnerable":
        # LAB ONLY: logging sengaja tidak berjalan untuk demonstrasi A09.
        return
    client_ip = request.client.host if request.client else "unknown"
    safe_details = details or {}
    is_alert = action in ALERT_ACTIONS
    session.add(
        AuditLog(
            actor_id=actor_id,
            action=action,
            severity="warning" if is_alert else "info",
            alerted=is_alert,
            entity_type=entity_type,
            entity_id=entity_id,
            details=safe_details,
            ip_address=client_ip,
        )
    )
    session.commit()
    if is_alert:
        logger.warning("[SECURITY ALERT] action=%s entity=%s id=%s ip=%s", action, entity_type, entity_id, client_ip)
