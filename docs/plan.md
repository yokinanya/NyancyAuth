# 统一用户系统（OAuth/OIDC）需求与技术栈分析方案

## 1. 摘要
你已明确的方向是：`自研核心服务`、`MVP 仅做认证核心`、`支持邮箱密码+社交登录`、`单一用户池多站点多 Client`、`后端 FastAPI + 前端 React/Next.js`、`单机/虚机部署`、`基础互联网合规`、`12个月 <10万活跃用户`。
本方案采用“协议标准优先 + 安全基线优先 + 单机可扩展架构”，先完成可用可审计的统一登录中心，再向权限与企业能力扩展。

## 2. 技能使用说明
本次未启用现有专项 Skill（前端设计/Next 优化/Python 工具链类），原因是当前任务是身份系统的产品与架构分析，不是代码实现或 UI 评审。

## 3. 需求分析（决策完成版）

## 3.1 目标
1. 为多个站点提供统一登录与身份认证。
2. 统一用户目录，站点作为独立 OAuth Client 接入。
3. 提供标准 OAuth 2.1 + OIDC 能力，降低各业务系统认证复杂度。
4. 首期仅覆盖“认证与会话管理”，不做复杂授权域模型。

## 3.2 MVP 范围（In Scope）
1. 账号体系：邮箱注册、邮箱验证、密码登录、重置密码。
2. 社交登录：Google + GitHub（默认首期）。
3. OIDC 核心端点：`authorize`、`token`、`userinfo`、`jwks`、`discovery`。
4. Token 生命周期管理：Access/ID/Refresh，刷新与撤销。
5. Client 管理：后台创建 Client、配置回调地址、密钥。
6. 同意页（Consent）与登录会话管理。
7. 审计日志：登录、授权、令牌签发、失败事件。

## 3.3 非范围（Out of Scope，后续阶段）
1. 细粒度权限（ABAC/ReBAC）与资源策略引擎。
2. 企业 SAML/SCIM、组织/租户高级隔离。
3. Passkey/WebAuthn、MFA 强制策略。
4. 动态 Client 注册、设备码流程、ROPC 流程。

## 3.4 成功标准（验收口径）
1. 两个独立站点可通过同一 IdP 完成登录并获取标准 OIDC Token。
2. 登录成功率 >= 99.9%（业务侧可观测）。
3. 所有高风险动作均有审计日志可追溯。
4. 关键安全基线达标（见第 7 节）。

## 4. 技术栈分析与选型

# 4.1 候选路径对比
1. 自研 FastAPI IdP（选中）
优点：与现有后端栈一致、可控性高、可按业务渐进演进。
风险：协议与安全实现复杂，需严格测试与安全审计。
2. Keycloak/Authentik 集成
优点：成熟稳定、上线快。
风险：与 Python 业务逻辑割裂、二次定制成本高。
3. 混合方案
优点：折中。
风险：架构复杂度上升，迁移成本前置。

## 4.2 推荐技术栈（按你当前决策）
1. 服务层：`Python 3.13 + FastAPI + Uvicorn/Gunicorn`
2. 协议层：`Authlib`（OAuth2/OIDC Provider 与社交 OAuth 客户端）
3. 数据层：`PostgreSQL 17 + SQLAlchemy 2 + Alembic`
4. 缓存与短期状态：`Redis 7`（会话、验证码、限流、临时挑战）
5. 密码安全：`argon2id`（通过 `passlib`）
6. Token/JWK：`Authlib JOSE`，签名算法首期 `RS256`
7. 异步任务：`Celery + Redis`（邮件、审计异步落库、风控预留）
8. 可观测性：`Prometheus + Grafana + Loki`（或等价栈）
9. 部署：`Docker Compose` 单机高可用基础（Nginx + App + Postgres + Redis）

## 4.3 为什么这套栈最合适
1. 与 FastAPI 现有能力一致，团队学习与维护成本最低。
2. 单机即可跑通全链路，满足 <10万用户阶段。
3. 组件可平滑迁移到 K8s/多实例，无需重写协议层。

## 5. 目标架构与模块划分

## 5.1 核心模块
1. `identity-core`：用户、凭证、社交身份绑定。
2. `oidc-provider`：授权码流程、PKCE、Token 签发、UserInfo。
3. `client-registry`：站点 Client 管理与密钥管理。
4. `session-consent`：浏览器会话、同意记录、登出。
5. `audit-security`：审计、限流、异常检测。

## 5.2 登录流程约束（MVP 固定）
1. 仅支持 `Authorization Code + PKCE`。
2. 禁用 Implicit/ROPC。
3. Public Client 强制 PKCE。
4. Redirect URI 严格白名单匹配。

## 6. 公共 API / 接口 / 类型（实现必须遵循）

## 6.1 OIDC 标准端点
1. `GET /.well-known/openid-configuration`
2. `GET /.well-known/jwks.json`
3. `GET/POST /oauth2/authorize`
4. `POST /oauth2/token`
5. `POST /oauth2/revoke`
6. `POST /oauth2/introspect`（仅内部资源服务）
7. `GET /oauth2/userinfo`
8. `POST /oauth2/logout`

## 6.2 管理端点（内部）
1. `POST /admin/clients`
2. `GET /admin/clients/{client_id}`
3. `PATCH /admin/clients/{client_id}`
4. `POST /admin/social-providers`
5. `GET /admin/audit-events`

## 6.3 关键数据类型（最小集合）
1. `User(id, email, email_verified, password_hash, status, created_at)`
2. `IdentityProviderLink(user_id, provider, provider_subject, metadata)`
3. `OAuthClient(client_id, client_secret_hash, redirect_uris, scopes, type)`
4. `AuthorizationCode(code_hash, client_id, user_id, code_challenge, expires_at)`
5. `RefreshToken(token_hash, client_id, user_id, scope, revoked_at, expires_at)`
6. `Consent(user_id, client_id, scopes, granted_at)`
7. `AuditEvent(event_type, actor, client_id, ip, user_agent, result, ts)`

## 7. 安全与合规基线（MVP 必做）
1. 全链路 HTTPS + HSTS，Cookie `HttpOnly + Secure + SameSite=Lax/Strict`。
2. 密码策略与 Argon2id，登录失败限流与账户短时锁定。
3. Refresh Token 仅存哈希，支持轮换与重放检测。
4. 密钥轮换机制：JWK 至少保留新旧两把活动窗口。
5. 审计日志不可篡改策略（至少应用级 append-only + 周期归档）。
6. CSRF 防护（授权与会话相关页面强制 token 校验）。
7. 依赖漏洞扫描与 SAST 纳入 CI。

## 8. 测试与验收场景

## 8.1 协议正确性
1. 授权码+PKCE 正常流程。
2. 错误 `redirect_uri` 拒绝。
3. 过期/重复 code 拒绝。
4. 错误 `code_verifier` 拒绝。
5. 用户撤销后 refresh token 不可用。

## 8.2 安全场景
1. 暴力破解限流触发。
2. Token 重放检测。
3. CSRF 攻击模拟被拦截。
4. 非法 scope 提升被拒绝。
5. JWK 轮换后旧 token 在窗口期行为符合预期。

## 8.3 业务联调
1. React SPA Client 登录、刷新、登出。
2. Next.js SSR Client 登录后服务端会话验证。
3. FastAPI 资源服务通过 JWKS 验签通过。

## 9. 里程碑（可直接执行）
1. 第1周：威胁建模、数据模型、端点契约冻结。
2. 第2-3周：OIDC 核心流程与本地账号体系。
3. 第4周：Google/GitHub 社交接入、Client 管理后台最小版。
4. 第5周：审计、限流、密钥轮换、回归测试。
5. 第6周：双站点联调、灰度上线与监控告警。

## 10. 明确假设与默认值
1. 认证域名默认：`auth.<your-domain>`。
2. 社交提供商默认：Google、GitHub。
3. Token 默认策略：Access 10分钟、ID 10分钟、Refresh 30天（轮换）。
4. 首期单机部署，数据库与 Redis 同机或同内网。
5. 不做多区域容灾，先做每日备份与恢复演练。
6. 用户主键 `sub` 全局唯一，不因站点变化而变化。
