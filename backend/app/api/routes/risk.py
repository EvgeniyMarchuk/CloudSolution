from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.schemas.risk import RiskCurrentResponse, RiskHistoryResponse, RiskSnapshotRead
from app.services.risk_service import RiskService

router = APIRouter(tags=['risk'])
risk_service = RiskService()


@router.get('/risk/current', response_model=RiskCurrentResponse)
def current_risk(db: Session = Depends(db_session)) -> RiskCurrentResponse:
    snapshot = risk_service.latest_snapshot(db)
    if snapshot is None:
        snapshot = risk_service.recalculate(db)
    return RiskCurrentResponse(snapshot=RiskSnapshotRead.model_validate(snapshot))


@router.get('/risk/history', response_model=RiskHistoryResponse)
def risk_history(
    db: Session = Depends(db_session),
    limit: int = Query(default=120, ge=1, le=2000),
) -> RiskHistoryResponse:
    items = risk_service.history(db, limit=limit)
    return RiskHistoryResponse(items=[RiskSnapshotRead.model_validate(item) for item in items])


@router.post('/recalculate', response_model=RiskCurrentResponse)
def recalculate(db: Session = Depends(db_session)) -> RiskCurrentResponse:
    snapshot = risk_service.recalculate(db)
    return RiskCurrentResponse(snapshot=RiskSnapshotRead.model_validate(snapshot))
