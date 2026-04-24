from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.models.event import Incident, NetworkEvent
from app.schemas.event import EventImportRequest, EventsResponse, ImportResponse, IncidentRead, TrafficEventIn, TrafficEventRead
from app.services.importer import parse_csv_events, parse_json_events, parse_pcap_events
from app.services.pipeline import EventPipeline

router = APIRouter(tags=['events'])
pipeline = EventPipeline()


@router.get('/events', response_model=EventsResponse)
def get_events(
    db: Session = Depends(db_session),
    limit: int = Query(default=200, ge=1, le=2000),
    include_incidents: bool = Query(default=True),
) -> EventsResponse:
    network_events = list(db.scalars(select(NetworkEvent).order_by(NetworkEvent.timestamp.desc()).limit(limit)))
    incidents: list[Incident] = []
    if include_incidents:
        incidents = list(db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(limit)))

    return EventsResponse(
        network_events=[TrafficEventRead.model_validate(item) for item in network_events],
        incidents=[IncidentRead.model_validate(item) for item in incidents],
    )


@router.post('/events/import', response_model=ImportResponse)
def import_events(payload: EventImportRequest, db: Session = Depends(db_session)) -> ImportResponse:
    events: list[TrafficEventIn] = []

    if payload.format in {'json', 'netflow'}:
        if payload.events is not None:
            events = payload.events
        elif payload.path:
            import json
            from pathlib import Path

            file_path = Path(payload.path)
            if not file_path.exists():
                raise HTTPException(status_code=404, detail=f'File not found: {payload.path}')
            with file_path.open('r', encoding='utf-8') as handle:
                content = json.load(handle)
            if not isinstance(content, list):
                raise HTTPException(status_code=400, detail='JSON file must contain a list of events')
            events = parse_json_events(content)
        else:
            raise HTTPException(status_code=400, detail='Provide events list or path for json/netflow import')
    elif payload.format == 'csv':
        if payload.csv_content:
            events = parse_csv_events(payload.csv_content)
        elif payload.path:
            from pathlib import Path

            file_path = Path(payload.path)
            if not file_path.exists():
                raise HTTPException(status_code=404, detail=f'File not found: {payload.path}')
            events = parse_csv_events(file_path.read_text(encoding='utf-8'))
        else:
            raise HTTPException(status_code=400, detail='Provide csv_content or path for csv import')
    elif payload.format == 'pcap':
        if not payload.path:
            raise HTTPException(status_code=400, detail='Provide path for pcap import')
        try:
            events = parse_pcap_events(payload.path)
        except Exception as exc:  # pragma: no cover - runtime integration path
            raise HTTPException(status_code=400, detail=f'PCAP parsing failed: {exc}') from exc
    else:
        raise HTTPException(status_code=400, detail=f'Unsupported import format: {payload.format}')

    result = pipeline.ingest_events(db, events=events, scenario=payload.scenario, run_detection=payload.run_detection)
    return ImportResponse(**result)
