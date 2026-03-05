from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.admin import router as admin_router
from app.api.auth import router as auth_router
from app.api.oidc import router as oidc_router
from app.core.config import settings
from app.db.base import init_db


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    yield


app = FastAPI(title=settings.app_name, version='0.1.0', lifespan=lifespan)


@app.get('/healthz')
def healthz():
    return {'ok': True}


app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(oidc_router)
