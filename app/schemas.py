from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class ClientCreateIn(BaseModel):
    redirect_uris: list[str]
    scopes: list[str] = ['openid', 'profile', 'email']
    client_type: str = 'confidential'


class ClientPatchIn(BaseModel):
    redirect_uris: list[str] | None = None
    scopes: list[str] | None = None
    is_active: bool | None = None


class ClientOut(BaseModel):
    client_id: str
    redirect_uris: list[str]
    scopes: list[str]
    client_type: str
    is_active: bool


class ClientCreatedOut(ClientOut):
    client_secret: str


class SocialProviderIn(BaseModel):
    provider: str
    client_id: str
    client_secret: str
    enabled: bool = True


class AuditEventOut(BaseModel):
    event_type: str
    actor: str
    client_id: str | None
    ip: str | None
    user_agent: str | None
    result: str
    detail: dict
    ts: datetime
