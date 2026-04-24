from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.schemas.alert import AlertRead, AlertsResponse
from app.services.alert_service import AlertService

router = APIRouter(tags=['alerts'])


@router.get('/alerts', response_model=AlertsResponse)
def get_alerts(
    db: Session = Depends(db_session),
    limit: int = Query(default=300, ge=1, le=2000),
    active_only: bool = Query(default=False),
) -> AlertsResponse:
    alerts = AlertService.list_alerts(db, limit=limit, active_only=active_only)
    return AlertsResponse(items=[AlertRead.model_validate(item) for item in alerts])
