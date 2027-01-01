from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    database_url: str
    opa_url: str = "http://127.0.0.1:8181"
    anthropic_api_key: str | None = None
    env: str = "dev"


settings = Settings()
DEFAULT_EXCEPTION_TTL_DAYS = 90
MAX_EXCEPTION_TTL_DAYS = 365
