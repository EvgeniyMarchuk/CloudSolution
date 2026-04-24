from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class TrafficEventIn(BaseModel):
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str = 'TCP'
    service: str | None = None
    packets: int = Field(default=1, ge=1)
    bytes: int = Field(default=0, ge=0)
    duration_sec: float = Field(default=0.0, ge=0.0)
    syn_count: int = Field(default=0, ge=0)
    ack_count: int = Field(default=0, ge=0)
    rst_count: int = Field(default=0, ge=0)
    failed_connections: int = Field(default=0, ge=0)
    request_signature: str | None = None
    entropy_score: float = Field(default=0.0, ge=0.0)
    is_internal_source: bool = False
    is_internal_destination: bool = False
    scenario: str | None = None
    raw: dict[str, object] = Field(default_factory=dict)


class TrafficEventRead(TrafficEventIn):
    model_config = ConfigDict(from_attributes=True)

    id: int


class IncidentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    detection_type: str
    confidence: float
    severity: str
    source_ip: str | None
    target_ip: str | None
    window_start: datetime
    window_end: datetime
    features: dict[str, object]
    related_defenses: list[str]
    risk_contribution: float
    status: str
    created_at: datetime


class EventImportRequest(BaseModel):
    format: Literal['json', 'csv', 'pcap', 'netflow'] = 'json'
    events: list[TrafficEventIn] | None = None
    csv_content: str | None = None
    path: str | None = None
    scenario: str | None = None
    run_detection: bool = True


class ImportResponse(BaseModel):
    ingested_events: int
    generated_incidents: int
    risk_snapshot_id: int | None = None
    detected_types: list[str] = Field(default_factory=list)


class EventsResponse(BaseModel):
    network_events: list[TrafficEventRead]
    incidents: list[IncidentRead]
