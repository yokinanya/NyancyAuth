from __future__ import annotations

from fastapi import Request, Response

from app.core.config import settings
from app.core.security import random_urlsafe


def issue_session(response: Response, user_id: int) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=str(user_id),
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )


def clear_session(response: Response) -> None:
    response.delete_cookie(settings.session_cookie_name)


def issue_csrf(response: Response) -> str:
    token = random_urlsafe(24)
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    return token


def verify_csrf(request: Request) -> bool:
    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    csrf_header = request.headers.get('x-csrf-token')
    return bool(csrf_cookie and csrf_header and csrf_cookie == csrf_header)
