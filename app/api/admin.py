from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.security import hash_password, random_urlsafe, utcnow
from app.db.session import get_db
from app.models import AuditEvent, OAuthClient, SocialProvider
from app.schemas import (
    AuditEventOut,
    ClientCreatedOut,
    ClientCreateIn,
    ClientOut,
    ClientPatchIn,
    SocialProviderIn,
)

router = APIRouter(prefix='/admin', tags=['admin'], dependencies=[Depends(require_admin)])


@router.post('/clients', response_model=ClientCreatedOut)
def create_client(payload: ClientCreateIn, db: Session = Depends(get_db)):
    raw_secret = random_urlsafe(24)
    client = OAuthClient(
        client_id=random_urlsafe(18),
        client_secret_hash=hash_password(raw_secret),
        redirect_uris=payload.redirect_uris,
        scopes=payload.scopes,
        client_type=payload.client_type,
        is_active=True,
        created_at=utcnow(),
    )
    db.add(client)
    db.commit()
    return ClientCreatedOut(
        client_id=client.client_id,
        client_secret=raw_secret,
        redirect_uris=client.redirect_uris,
        scopes=client.scopes,
        client_type=client.client_type,
        is_active=client.is_active,
    )


@router.get('/clients/{client_id}', response_model=ClientOut)
def get_client(client_id: str, db: Session = Depends(get_db)):
    client = db.query(OAuthClient).filter_by(client_id=client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail='client_not_found')
    return ClientOut(
        client_id=client.client_id,
        redirect_uris=client.redirect_uris,
        scopes=client.scopes,
        client_type=client.client_type,
        is_active=client.is_active,
    )


@router.patch('/clients/{client_id}', response_model=ClientOut)
def patch_client(client_id: str, payload: ClientPatchIn, db: Session = Depends(get_db)):
    client = db.query(OAuthClient).filter_by(client_id=client_id).first()
    if not client:
        raise HTTPException(status_code=404, detail='client_not_found')
    if payload.redirect_uris is not None:
        client.redirect_uris = payload.redirect_uris
    if payload.scopes is not None:
        client.scopes = payload.scopes
    if payload.is_active is not None:
        client.is_active = payload.is_active
    db.commit()
    return ClientOut(
        client_id=client.client_id,
        redirect_uris=client.redirect_uris,
        scopes=client.scopes,
        client_type=client.client_type,
        is_active=client.is_active,
    )


@router.post('/social-providers')
def upsert_social_provider(payload: SocialProviderIn, db: Session = Depends(get_db)):
    item = db.query(SocialProvider).filter_by(provider=payload.provider).first()
    if not item:
        item = SocialProvider(
            provider=payload.provider,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            enabled=payload.enabled,
        )
        db.add(item)
    else:
        item.client_id = payload.client_id
        item.client_secret = payload.client_secret
        item.enabled = payload.enabled
    db.commit()
    return {'ok': True}


@router.get('/audit-events', response_model=list[AuditEventOut])
def get_audit_events(limit: int = 100, db: Session = Depends(get_db)):
    rows = db.query(AuditEvent).order_by(AuditEvent.ts.desc()).limit(min(limit, 1000)).all()
    return [
        AuditEventOut(
            event_type=x.event_type,
            actor=x.actor,
            client_id=x.client_id,
            ip=x.ip,
            user_agent=x.user_agent,
            result=x.result,
            detail=x.detail,
            ts=x.ts,
        )
        for x in rows
    ]
