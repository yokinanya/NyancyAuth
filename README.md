# NyancyAuth

A self-hosted OAuth2/OIDC auth center MVP built with FastAPI.

## Features
- Email/password register and login
- OIDC endpoints: authorize, token, userinfo, jwks, discovery, revoke, introspect, logout
- OAuth Client management endpoints
- Social provider config management endpoint
- Audit event querying endpoint
- PKCE (S256) enforcement for authorization code flow
- Refresh token hashing + rotation + replay detection

## Quick Start
1. `uv sync --dev`
2. `uv run uvicorn app.main:app --reload`
3. Open `http://127.0.0.1:8000/docs`

## Default Environment
- `DATABASE_URL=sqlite:///./nyancy_auth.db`
- `AUTH_BASE_URL=http://127.0.0.1:8000`
- `ADMIN_API_TOKEN=change-me`

## Notes
- This is MVP-level code aligned with `docs/plan.md`.
- For production, use PostgreSQL + Redis + external mail service + secret manager.
