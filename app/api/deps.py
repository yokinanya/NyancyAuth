from __future__ import annotations

from fastapi import Depends, Header, HTTPException, Request
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db
from app.models import User

DBSession = Depends(get_db)


def require_admin(x_admin_token: str = Header(default='')) -> None:
    if x_admin_token != settings.admin_api_token:
        raise HTTPException(status_code=403, detail='admin_forbidden')


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    raw = request.cookies.get(settings.session_cookie_name)
    if not raw:
        raise HTTPException(status_code=401, detail='login_required')
    if not raw.isdigit():
        raise HTTPException(status_code=401, detail='invalid_session')
    user = db.query(User).filter_by(id=int(raw), status='active').first()
    if not user:
        raise HTTPException(status_code=401, detail='invalid_session')
    return user
