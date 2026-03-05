from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.security import hash_token, key_manager, utcnow, verify_password
from app.db.session import get_db
from app.models import OAuthClient, RefreshToken
from app.services.audit import write_audit
from app.services.oidc import OIDCService

router = APIRouter(tags=['oidc'])


def _require_client_secret_if_needed(client: OAuthClient, client_secret: str | None) -> None:
    if client.client_type == 'confidential':
        if not client_secret or not verify_password(client_secret, client.client_secret_hash):
            raise HTTPException(status_code=400, detail='invalid_client')


@router.get('/.well-known/openid-configuration')
def discovery():
    issuer = settings.auth_base_url
    return {
        'issuer': issuer,
        'authorization_endpoint': f'{issuer}/oauth2/authorize',
        'token_endpoint': f'{issuer}/oauth2/token',
        'userinfo_endpoint': f'{issuer}/oauth2/userinfo',
        'jwks_uri': f'{issuer}/.well-known/jwks.json',
        'revocation_endpoint': f'{issuer}/oauth2/revoke',
        'introspection_endpoint': f'{issuer}/oauth2/introspect',
        'end_session_endpoint': f'{issuer}/oauth2/logout',
        'response_types_supported': ['code'],
        'grant_types_supported': ['authorization_code', 'refresh_token'],
        'subject_types_supported': ['public'],
        'id_token_signing_alg_values_supported': ['RS256'],
        'token_endpoint_auth_methods_supported': ['client_secret_post', 'none'],
        'scopes_supported': ['openid', 'profile', 'email', 'offline_access'],
    }


@router.get('/.well-known/jwks.json')
def jwks():
    return key_manager.jwks()


@router.get('/oauth2/authorize')
def authorize(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    state: str | None = None,
    code_challenge: str | None = None,
    code_challenge_method: str | None = None,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    if response_type != 'code':
        raise HTTPException(status_code=400, detail='unsupported_response_type')
    if not code_challenge or code_challenge_method != 'S256':
        raise HTTPException(status_code=400, detail='pkce_required')

    client = OIDCService.get_client_or_400(db, client_id)
    OIDCService.validate_redirect_uri(client, redirect_uri)
    OIDCService.validate_scope(client, scope)

    code = OIDCService.create_authorization_code(
        db,
        client_id=client.client_id,
        user_id=user.id,
        redirect_uri=redirect_uri,
        scope=scope,
        code_challenge=code_challenge,
        code_challenge_method=code_challenge_method,
    )
    query = {'code': code}
    if state:
        query['state'] = state

    write_audit(
        db,
        event_type='oauth.authorize',
        actor=str(user.id),
        result='success',
        request=request,
        client_id=client.client_id,
        detail={'scope': scope},
    )
    return RedirectResponse(f'{redirect_uri}?{urlencode(query)}', status_code=302)


@router.post('/oauth2/token')
def token(
    request: Request,
    grant_type: str = Form(...),
    client_id: str = Form(...),
    client_secret: str | None = Form(default=None),
    code: str | None = Form(default=None),
    redirect_uri: str | None = Form(default=None),
    code_verifier: str | None = Form(default=None),
    refresh_token: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    client = OIDCService.get_client_or_400(db, client_id)
    _require_client_secret_if_needed(client, client_secret)

    if grant_type == 'authorization_code':
        if not code or not redirect_uri or not code_verifier:
            raise HTTPException(status_code=400, detail='invalid_request')
        data = OIDCService.exchange_code(
            db,
            client=client,
            code=code,
            redirect_uri=redirect_uri,
            code_verifier=code_verifier,
        )
    elif grant_type == 'refresh_token':
        if not refresh_token:
            raise HTTPException(status_code=400, detail='invalid_request')
        data = OIDCService.rotate_refresh(db, client=client, refresh_token=refresh_token)
    else:
        raise HTTPException(status_code=400, detail='unsupported_grant_type')

    write_audit(
        db,
        event_type='oauth.token',
        actor=client_id,
        result='success',
        request=request,
        client_id=client_id,
        detail={'grant_type': grant_type},
    )
    return data


@router.post('/oauth2/revoke')
def revoke(
    request: Request,
    token: str = Form(...),
    client_id: str = Form(...),
    client_secret: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    client = OIDCService.get_client_or_400(db, client_id)
    _require_client_secret_if_needed(client, client_secret)

    hashed = hash_token(token)
    ref = db.query(RefreshToken).filter_by(token_hash=hashed, client_id=client_id).first()
    if ref and not ref.revoked_at:
        ref.revoked_at = utcnow()
        db.commit()

    write_audit(
        db,
        event_type='oauth.revoke',
        actor=client_id,
        result='success',
        request=request,
        client_id=client_id,
    )
    return {'revoked': True}


@router.post('/oauth2/introspect')
def introspect(
    token: str = Form(...),
    client_id: str = Form(...),
    client_secret: str | None = Form(default=None),
    db: Session = Depends(get_db),
):
    client = OIDCService.get_client_or_400(db, client_id)
    _require_client_secret_if_needed(client, client_secret)

    hashed = hash_token(token)
    ref = db.query(RefreshToken).filter_by(token_hash=hashed, client_id=client_id).first()
    if ref:
        active = ref.revoked_at is None and ref.expires_at > utcnow()
        return {
            'active': active,
            'client_id': ref.client_id,
            'sub': str(ref.user_id),
            'scope': ref.scope,
            'exp': int(ref.expires_at.timestamp()),
            'token_type': 'refresh_token',
        }

    try:
        claims = key_manager.decode(token, audience=client_id)
        return {
            'active': True,
            'client_id': claims.get('client_id'),
            'sub': claims.get('sub'),
            'scope': claims.get('scope'),
            'exp': claims.get('exp'),
            'token_type': claims.get('token_type', 'access_token'),
        }
    except Exception:
        return {'active': False}


@router.get('/oauth2/userinfo')
def userinfo(request: Request):
    auth = request.headers.get('authorization', '')
    if not auth.startswith('Bearer '):
        raise HTTPException(status_code=401, detail='missing_bearer_token')
    token = auth.removeprefix('Bearer ').strip()
    try:
        claims = key_manager.decode(token)
    except Exception as exc:
        raise HTTPException(status_code=401, detail='invalid_token') from exc

    if claims.get('token_type') != 'access_token':
        raise HTTPException(status_code=401, detail='invalid_token_type')

    return {
        'sub': claims.get('sub'),
        'email': claims.get('email'),
        'email_verified': True,
    }


@router.post('/oauth2/logout')
def oidc_logout():
    return {'ok': True, 'message': 'call /auth/logout to clear browser session'}
