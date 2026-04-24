from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.schemas.config import ConfigPayload, ConfigResponse
from app.services.config_service import ConfigService

router = APIRouter(tags=['config'])


@router.get('/config', response_model=ConfigResponse)
def get_config(db: Session = Depends(db_session)) -> ConfigResponse:
    config = ConfigService.get_config(db)
    return ConfigResponse(**config)


@router.put('/config', response_model=ConfigResponse)
def put_config(payload: ConfigPayload, db: Session = Depends(db_session)) -> ConfigResponse:
    config = ConfigService.set_config(
        db,
        global_config=payload.global_config,
        risk_model=payload.risk_model,
    )
    return ConfigResponse(**config)
