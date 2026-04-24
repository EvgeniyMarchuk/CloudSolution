from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.schemas.event import ImportResponse, TrafficEventIn
from app.services.pipeline import EventPipeline
from app.services.simulator import TrafficSimulator

router = APIRouter(tags=['simulation'])
simulator = TrafficSimulator(seed=73)
pipeline = EventPipeline()


@router.post('/simulate/{scenario}', response_model=ImportResponse)
def simulate(
    scenario: str,
    db: Session = Depends(db_session),
    count: int = Query(default=300, ge=20, le=3000),
) -> ImportResponse:
    try:
        generated = simulator.generate(scenario, count=count)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    events = [TrafficEventIn(**event) for event in generated]
    result = pipeline.ingest_events(db, events=events, scenario=scenario, run_detection=True)
    return ImportResponse(**result)
