from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', env_file_encoding='utf-8', extra='ignore')

    app_name: str = 'NyancyAuth'
    auth_base_url: str = 'http://127.0.0.1:8000'
    database_url: str = 'sqlite:///./nyancy_auth.db'

    admin_api_token: str = 'change-me'
    session_cookie_name: str = 'nyancy_session'
    csrf_cookie_name: str = 'nyancy_csrf'

    access_token_ttl_seconds: int = 600
    id_token_ttl_seconds: int = 600
    refresh_token_ttl_seconds: int = 30 * 24 * 3600
    auth_code_ttl_seconds: int = 120

    cookie_secure: bool = False
    cookie_samesite: str = 'lax'


settings = Settings()
