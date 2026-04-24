from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AlertRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    level: str
    message: str
    incident_id: int | None
    risk_snapshot_id: int | None
    is_active: bool
    created_at: datetime


class AlertsResponse(BaseModel):
    items: list[AlertRead]
