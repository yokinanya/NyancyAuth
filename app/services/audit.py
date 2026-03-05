from __future__ import annotations

from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.security import utcnow
from app.models import AuditEvent


def write_audit(
    db: Session,
    *,
    event_type: str,
    actor: str,
    result: str,
    request: Request | None = None,
    client_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    event = AuditEvent(
        event_type=event_type,
        actor=actor,
        client_id=client_id,
        ip=(request.client.host if request and request.client else None),
        user_agent=request.headers.get('user-agent') if request else None,
        result=result,
        detail=detail or {},
        ts=utcnow(),
    )
    db.add(event)
    db.commit()
