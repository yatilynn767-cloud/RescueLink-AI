from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):

    # Application Configuration

    app_name: str = "RescueLink-AI Backend"

    app_env: Literal[
        "development", "testing", "production"
    ] = "development"

    app_host: str = "127.0.0.1"
    app_port: int = 8000

    # Database Configuration

    database_host: str = "localhost"
    database_port: int = 5432
    database_name: str = "rescuelink"
    database_user: str = "rescuelink_app"
    database_password: SecretStr

    # Authentication Configuration

    auth_secret_key: SecretStr | None = None
    auth_access_token_minutes: int = Field(default=15, gt=0)
    auth_refresh_token_days: int = Field(default=7, gt=0)
    auth_issuer: str = "rescuelink-backend"
    auth_audience: str = "rescuelink-api"

    # Environment Configuration

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Database Connection URL

    @property
    def database_url(self) -> URL:
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.database_user,
            password=self.database_password.get_secret_value(),
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
