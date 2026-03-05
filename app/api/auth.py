from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password, utcnow, verify_password
from app.db.session import get_db
from app.models import User
from app.schemas import LoginIn, RegisterIn
from app.services.audit import write_audit
from app.services.session import clear_session, issue_csrf, issue_session, verify_csrf

router = APIRouter(prefix='/auth', tags=['auth'])


@router.post('/register')
def register(payload: RegisterIn, request: Request, db: Session = Depends(get_db)):
    exists = db.query(User).filter_by(email=payload.email).first()
    if exists:
        raise HTTPException(status_code=400, detail='email_exists')
    user = User(
        email=payload.email,
        email_verified=False,
        password_hash=hash_password(payload.password),
        status='active',
        created_at=utcnow(),
    )
    db.add(user)
    db.commit()
    write_audit(
        db,
        event_type='user.register',
        actor=payload.email,
        result='success',
        request=request,
    )
    return {'ok': True, 'user_id': user.id}


@router.post('/login')
def login(payload: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    user = db.query(User).filter_by(email=payload.email).first()
    if not user:
        write_audit(
            db,
            event_type='user.login',
            actor=payload.email,
            result='failed',
            request=request,
            detail={'reason': 'not_found'},
        )
        raise HTTPException(status_code=401, detail='invalid_credentials')

    now = utcnow()
    if user.locked_until and user.locked_until > now:
        raise HTTPException(status_code=429, detail='account_locked')

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= 5:
            user.locked_until = now + timedelta(minutes=10)
            user.failed_login_count = 0
        db.commit()
        write_audit(
            db,
            event_type='user.login',
            actor=payload.email,
            result='failed',
            request=request,
            detail={'reason': 'wrong_password'},
        )
        raise HTTPException(status_code=401, detail='invalid_credentials')

    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    issue_session(response, user.id)
    csrf_token = issue_csrf(response)
    write_audit(db, event_type='user.login', actor=str(user.id), result='success', request=request)
    return {'ok': True, 'csrf_token': csrf_token}


@router.post('/logout')
def logout(request: Request, response: Response, db: Session = Depends(get_db)):
    if not verify_csrf(request):
        raise HTTPException(status_code=403, detail='csrf_invalid')
    clear_session(response)
    response.delete_cookie(settings.csrf_cookie_name)
    write_audit(db, event_type='user.logout', actor='session', result='success', request=request)
    return {'ok': True}
