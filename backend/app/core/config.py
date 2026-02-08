"""Application configuration via environment variables."""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    APP_NAME: str = "Infrasure Internet Risk Intelligence"
    APP_VERSION: str = "0.1.0"
    DEBUG: bool = False

    # Database
    DATABASE_URL: str = "postgresql://infrasure:infrasure@localhost:5432/infrasure"

    # Auth
    SECRET_KEY: str = "change-me-in-production-use-openssl-rand-hex-32"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ALGORITHM: str = "HS256"

    # Redis (for Celery task queue)
    REDIS_URL: str = "redis://localhost:6379/0"

    # External data source settings
    RIPE_RIS_API_URL: str = "https://stat.ripe.net/data"
    ROUTEVIEWS_URL: str = "http://www.routeviews.org"

    # Rate limiting
    API_RATE_LIMIT_PER_MINUTE: int = 60

    class Config:
        env_file = ".env"


settings = Settings()
