from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from app.core.config import settings

pwd_context = CryptContext(schemes=['argon2'], deprecated='auto')


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode('utf-8')).hexdigest()


def random_urlsafe(size: int = 32) -> str:
    return secrets.token_urlsafe(size)


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    digest = hashlib.sha256(code_verifier.encode('ascii')).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')
    return secrets.compare_digest(challenge, code_challenge)


def b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')


@dataclass
class SignKey:
    kid: str
    private_pem: str
    public_pem: str


class JwtClaims(BaseModel):
    sub: str
    aud: str | list[str]
    iss: str
    exp: int
    iat: int
    scope: str | None = None
    client_id: str | None = None
    token_type: str
    email: str | None = None


class KeyManager:
    def __init__(self) -> None:
        self._active = self._gen_key('kid-active')
        self._previous = self._gen_key('kid-prev')

    @staticmethod
    def _gen_key(kid: str) -> SignKey:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode('utf-8')
        public_pem = key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode('utf-8')
        return SignKey(kid=kid, private_pem=private_pem, public_pem=public_pem)

    def rotate(self) -> None:
        self._previous = self._active
        self._active = self._gen_key(f'kid-{int(utcnow().timestamp())}')

    @property
    def active(self) -> SignKey:
        return self._active

    @property
    def previous(self) -> SignKey:
        return self._previous

    def jwks(self) -> dict[str, list[dict[str, Any]]]:
        from cryptography.hazmat.primitives import serialization

        keys = []
        for item in (self._active, self._previous):
            pub = serialization.load_pem_public_key(item.public_pem.encode('utf-8'))
            numbers = pub.public_numbers()  # type: ignore[attr-defined]
            keys.append(
                {
                    'kty': 'RSA',
                    'kid': item.kid,
                    'alg': 'RS256',
                    'use': 'sig',
                    'n': b64url_uint(numbers.n),
                    'e': b64url_uint(numbers.e),
                }
            )
        return {'keys': keys}

    def sign(self, payload: dict[str, Any], *, use_previous: bool = False) -> str:
        key = self._previous if use_previous else self._active
        return jwt.encode(payload, key.private_pem, algorithm='RS256', headers={'kid': key.kid})

    def decode(self, token: str, audience: str | None = None) -> dict[str, Any]:
        for key in (self._active, self._previous):
            try:
                return jwt.decode(
                    token,
                    key.public_pem,
                    algorithms=['RS256'],
                    options={'require': ['exp', 'iat', 'iss', 'sub']},
                    audience=audience,
                    issuer=settings.auth_base_url,
                )
            except jwt.PyJWTError:
                continue
        raise jwt.InvalidTokenError('token verification failed')


key_manager = KeyManager()


def build_token_payload(
    *,
    sub: str,
    aud: str,
    token_type: str,
    client_id: str,
    scope: str | None = None,
    email: str | None = None,
    ttl_seconds: int,
) -> dict[str, Any]:
    now = utcnow()
    exp = now + timedelta(seconds=ttl_seconds)
    payload = {
        'sub': sub,
        'aud': aud,
        'iss': settings.auth_base_url,
        'iat': int(now.timestamp()),
        'exp': int(exp.timestamp()),
        'client_id': client_id,
        'scope': scope,
        'token_type': token_type,
    }
    if email:
        payload['email'] = email
    return payload
