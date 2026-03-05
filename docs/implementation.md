# NyancyAuth MVP 实现说明

本实现基于 `docs/plan.md`，完成以下能力：

1. 用户认证：邮箱密码注册/登录/登出。
2. OIDC 端点：
   - `GET /.well-known/openid-configuration`
   - `GET /.well-known/jwks.json`
   - `GET /oauth2/authorize`
   - `POST /oauth2/token`
   - `POST /oauth2/revoke`
   - `POST /oauth2/introspect`
   - `GET /oauth2/userinfo`
   - `POST /oauth2/logout`
3. 管理端点：
   - `POST /admin/clients`
   - `GET /admin/clients/{client_id}`
   - `PATCH /admin/clients/{client_id}`
   - `POST /admin/social-providers`
   - `GET /admin/audit-events`
4. 安全基线：
   - Argon2id 密码哈希
   - Authorization Code + PKCE(S256)
   - Refresh Token 哈希存储 + 轮换 + 重放检测
   - CSRF 头/Cookie 双提交校验（登出）
   - 审计日志
   - JWK 新旧双 key 暴露（内存轮换能力）

## 启动

```bash
uv sync --dev
uv run uvicorn app.main:app --reload
```

## 测试

```bash
uv run pytest
```
