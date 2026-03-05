from __future__ import annotations

from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    build_token_payload,
    hash_token,
    key_manager,
    random_urlsafe,
    utcnow,
    verify_pkce,
)
from app.models import AuthorizationCode, OAuthClient, RefreshToken, User


class OIDCService:
    @staticmethod
    def get_client_or_400(db: Session, client_id: str) -> OAuthClient:
        client = db.query(OAuthClient).filter_by(client_id=client_id, is_active=True).first()
        if not client:
            raise HTTPException(status_code=400, detail='invalid_client')
        return client

    @staticmethod
    def validate_redirect_uri(client: OAuthClient, redirect_uri: str) -> None:
        if redirect_uri not in client.redirect_uris:
            raise HTTPException(status_code=400, detail='invalid_redirect_uri')

    @staticmethod
    def validate_scope(client: OAuthClient, scope: str) -> None:
        requested = set(scope.split())
        allowed = set(client.scopes)
        if not requested.issubset(allowed):
            raise HTTPException(status_code=400, detail='invalid_scope')

    @staticmethod
    def create_authorization_code(
        db: Session,
        *,
        client_id: str,
        user_id: int,
        redirect_uri: str,
        scope: str,
        code_challenge: str,
        code_challenge_method: str,
    ) -> str:
        raw_code = random_urlsafe(32)
        code = AuthorizationCode(
            code_hash=hash_token(raw_code),
            client_id=client_id,
            user_id=user_id,
            redirect_uri=redirect_uri,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            expires_at=utcnow() + timedelta(seconds=settings.auth_code_ttl_seconds),
        )
        db.add(code)
        db.commit()
        return raw_code

    @staticmethod
    def exchange_code(
        db: Session,
        *,
        client: OAuthClient,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> dict:
        db_code = db.query(AuthorizationCode).filter_by(code_hash=hash_token(code)).first()
        if not db_code:
            raise HTTPException(status_code=400, detail='invalid_grant')
        if db_code.client_id != client.client_id or db_code.redirect_uri != redirect_uri:
            raise HTTPException(status_code=400, detail='invalid_grant')
        if db_code.consumed_at is not None or db_code.expires_at < utcnow():
            raise HTTPException(status_code=400, detail='invalid_grant')
        if db_code.code_challenge_method != 'S256':
            raise HTTPException(status_code=400, detail='invalid_request')
        if not verify_pkce(code_verifier, db_code.code_challenge):
            raise HTTPException(status_code=400, detail='invalid_grant')

        user = db.query(User).filter_by(id=db_code.user_id, status='active').first()
        if not user:
            raise HTTPException(status_code=400, detail='invalid_grant')

        db_code.consumed_at = utcnow()

        access_payload = build_token_payload(
            sub=str(user.id),
            aud=client.client_id,
            token_type='access_token',
            client_id=client.client_id,
            scope=db_code.scope,
            email=user.email,
            ttl_seconds=settings.access_token_ttl_seconds,
        )
        id_payload = build_token_payload(
            sub=str(user.id),
            aud=client.client_id,
            token_type='id_token',
            client_id=client.client_id,
            scope='openid',
            email=user.email,
            ttl_seconds=settings.id_token_ttl_seconds,
        )

        refresh_raw = random_urlsafe(40)
        refresh = RefreshToken(
            token_hash=hash_token(refresh_raw),
            client_id=client.client_id,
            user_id=user.id,
            scope=db_code.scope,
            expires_at=utcnow() + timedelta(seconds=settings.refresh_token_ttl_seconds),
        )
        db.add(refresh)
        db.commit()

        return {
            'token_type': 'Bearer',
            'access_token': key_manager.sign(access_payload),
            'id_token': key_manager.sign(id_payload),
            'refresh_token': refresh_raw,
            'expires_in': settings.access_token_ttl_seconds,
            'scope': db_code.scope,
        }

    @staticmethod
    def rotate_refresh(
        db: Session,
        *,
        client: OAuthClient,
        refresh_token: str,
    ) -> dict:
        hashed = hash_token(refresh_token)
        existing = db.query(RefreshToken).filter_by(token_hash=hashed).first()
        if not existing:
            raise HTTPException(status_code=400, detail='invalid_grant')
        if existing.client_id != client.client_id:
            raise HTTPException(status_code=400, detail='invalid_grant')
        if existing.expires_at < utcnow():
            raise HTTPException(status_code=400, detail='invalid_grant')
        if existing.revoked_at is not None:
            raise HTTPException(status_code=400, detail='invalid_grant_replay_detected')

        user = db.query(User).filter_by(id=existing.user_id, status='active').first()
        if not user:
            raise HTTPException(status_code=400, detail='invalid_grant')

        existing.revoked_at = utcnow()
        new_raw = random_urlsafe(40)
        new_refresh = RefreshToken(
            token_hash=hash_token(new_raw),
            client_id=existing.client_id,
            user_id=existing.user_id,
            scope=existing.scope,
            rotated_from_hash=existing.token_hash,
            expires_at=utcnow() + timedelta(seconds=settings.refresh_token_ttl_seconds),
        )
        db.add(new_refresh)

        access_payload = build_token_payload(
            sub=str(user.id),
            aud=client.client_id,
            token_type='access_token',
            client_id=client.client_id,
            scope=existing.scope,
            email=user.email,
            ttl_seconds=settings.access_token_ttl_seconds,
        )
        id_payload = build_token_payload(
            sub=str(user.id),
            aud=client.client_id,
            token_type='id_token',
            client_id=client.client_id,
            scope='openid',
            email=user.email,
            ttl_seconds=settings.id_token_ttl_seconds,
        )
        db.commit()

        return {
            'token_type': 'Bearer',
            'access_token': key_manager.sign(access_payload),
            'id_token': key_manager.sign(id_payload),
            'refresh_token': new_raw,
            'expires_in': settings.access_token_ttl_seconds,
            'scope': existing.scope,
        }
