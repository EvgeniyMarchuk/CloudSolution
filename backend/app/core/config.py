from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file='.env', env_file_encoding='utf-8', extra='ignore')

    app_name: str = 'Cloud Risk Monitor'
    app_version: str = '0.1.0'
    environment: str = 'development'

    database_url: str = Field(
        default='postgresql+psycopg2://cloud:cloud@db:5432/cloud_risk',
        alias='DATABASE_URL',
    )
    log_level: str = Field(default='INFO', alias='LOG_LEVEL')

    default_config_path: Path = Field(
        default=Path(__file__).resolve().parents[3] / 'config' / 'default_config.yaml',
        alias='DEFAULT_CONFIG_PATH',
    )

    worker_interval_sec: int = Field(default=20, alias='WORKER_INTERVAL_SEC')


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
