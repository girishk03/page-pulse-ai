from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    PORT: int = 8080
    REDIS_URL: str = "redis://localhost:6379/0"
    RATE_LIMIT_RPS: float = 5.0
    RATE_LIMIT_BURST: int = 10
    MAX_CONCURRENCY: int = 10
    DEFAULT_CACHE_TTL_SEC: int = 300
    MAX_RESPONSE_SIZE_BYTES: int = 2097152  # 2MB
    OUTBOUND_TIMEOUT_SEC: float = 4.0

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True
    )

settings = Settings()
