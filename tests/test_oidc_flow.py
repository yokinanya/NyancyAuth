from __future__ import annotations

import base64
import hashlib
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from app.db.base import reset_db
from app.main import app


def _pkce_pair() -> tuple[str, str]:
    verifier = 'a' * 64
    digest = hashlib.sha256(verifier.encode('ascii')).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
    return verifier, challenge


def _reset_db() -> None:
    reset_db()


def test_authorization_code_with_pkce_success() -> None:
    _reset_db()
    with TestClient(app) as client:
        reg = client.post(
            '/auth/register',
            json={'email': 'u@example.com', 'password': 'password1234'},
        )
        assert reg.status_code == 200

        login = client.post(
            '/auth/login',
            json={'email': 'u@example.com', 'password': 'password1234'},
        )
        assert login.status_code == 200

        create_client = client.post(
            '/admin/clients',
            headers={'x-admin-token': 'change-me'},
            json={
                'redirect_uris': ['http://client.local/callback'],
                'scopes': ['openid', 'profile', 'email'],
                'client_type': 'confidential',
            },
        )
        assert create_client.status_code == 200
        c = create_client.json()

        verifier, challenge = _pkce_pair()
        authz = client.get(
            '/oauth2/authorize',
            params={
                'response_type': 'code',
                'client_id': c['client_id'],
                'redirect_uri': 'http://client.local/callback',
                'scope': 'openid email',
                'state': 'xyz',
                'code_challenge': challenge,
                'code_challenge_method': 'S256',
            },
            follow_redirects=False,
        )
        assert authz.status_code == 302

        location = authz.headers['location']
        parsed = urlparse(location)
        assert parsed.path == '/callback'
        q = parse_qs(parsed.query)
        code = q['code'][0]

        token = client.post(
            '/oauth2/token',
            data={
                'grant_type': 'authorization_code',
                'client_id': c['client_id'],
                'client_secret': c['client_secret'],
                'code': code,
                'redirect_uri': 'http://client.local/callback',
                'code_verifier': verifier,
            },
        )
        assert token.status_code == 200
        body = token.json()
        assert 'access_token' in body
        assert 'id_token' in body
        assert 'refresh_token' in body


def test_wrong_code_verifier_rejected() -> None:
    _reset_db()
    with TestClient(app) as client:
        client.post('/auth/register', json={'email': 'u2@example.com', 'password': 'password1234'})
        client.post('/auth/login', json={'email': 'u2@example.com', 'password': 'password1234'})

        create_client = client.post(
            '/admin/clients',
            headers={'x-admin-token': 'change-me'},
            json={
                'redirect_uris': ['http://client.local/callback'],
                'scopes': ['openid', 'profile', 'email'],
                'client_type': 'confidential',
            },
        )
        c = create_client.json()
        verifier, challenge = _pkce_pair()

        authz = client.get(
            '/oauth2/authorize',
            params={
                'response_type': 'code',
                'client_id': c['client_id'],
                'redirect_uri': 'http://client.local/callback',
                'scope': 'openid email',
                'code_challenge': challenge,
                'code_challenge_method': 'S256',
            },
            follow_redirects=False,
        )
        code = parse_qs(urlparse(authz.headers['location']).query)['code'][0]

        token = client.post(
            '/oauth2/token',
            data={
                'grant_type': 'authorization_code',
                'client_id': c['client_id'],
                'client_secret': c['client_secret'],
                'code': code,
                'redirect_uri': 'http://client.local/callback',
                'code_verifier': verifier + 'bad',
            },
        )
        assert token.status_code == 400
        assert token.json()['detail'] == 'invalid_grant'
