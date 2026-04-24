from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DefenseContribution(BaseModel):
    defense_code: str
    defense_name: str
    success_probability: float
    attack_risk_delta: float
    normalized_importance: float


class RiskSnapshotRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    protection_probability: float
    attack_probability: float
    expected_damage: float
    risk_value: float
    acceptable_attack_probability: float
    reserve_margin: float
    status_color: str
    defense_breakdown: list[dict[str, object]]
    triggered_incident_ids: list[int]
    notes: dict[str, object]


class RiskCurrentResponse(BaseModel):
    snapshot: RiskSnapshotRead


class RiskHistoryResponse(BaseModel):
    items: list[RiskSnapshotRead]
