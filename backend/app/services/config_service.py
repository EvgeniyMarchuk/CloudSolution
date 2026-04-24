from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.defaults import clone_default_global_config, clone_default_risk_model
from app.models.config import ConfigEntry


class ConfigService:
    @staticmethod
    def get_config(db: Session) -> dict[str, dict[str, object]]:
        entries = {entry.key: entry.value for entry in db.scalars(select(ConfigEntry)).all()}
        global_config = entries.get('global_config') or clone_default_global_config()
        risk_model = entries.get('risk_model') or clone_default_risk_model()
        return {
            'global_config': global_config,
            'risk_model': risk_model,
        }

    @staticmethod
    def set_config(db: Session, global_config: dict[str, object], risk_model: dict[str, object]) -> dict[str, dict[str, object]]:
        ConfigService._upsert(db, 'global_config', global_config)
        ConfigService._upsert(db, 'risk_model', risk_model)
        db.commit()
        return ConfigService.get_config(db)

    @staticmethod
    def _upsert(db: Session, key: str, value: dict[str, object]) -> None:
        item = db.scalar(select(ConfigEntry).where(ConfigEntry.key == key))
        if item is None:
            db.add(ConfigEntry(key=key, value=value))
        else:
            item.value = value
