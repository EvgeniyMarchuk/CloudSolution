from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class DefenseLevelPayload(BaseModel):
    id: int | None = None
    name: str
    weight: float = Field(ge=0.0)
    success_probability: float = Field(ge=0.0, le=1.0)
    damage_modifier: float = Field(ge=0.0, default=1.0)
    is_enabled: bool = True


class DefensePayload(BaseModel):
    code: str
    name: str
    description: str
    enabled: bool = True
    weight: float = Field(default=1.0, ge=0.0)
    prior_strength: float = Field(default=10.0, ge=1.0)
    event_mapping: list[str] = Field(default_factory=list)
    levels: list[DefenseLevelPayload] = Field(default_factory=list)


class DefenseLevelRead(DefenseLevelPayload):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime


class CalibrationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    alpha: float
    beta: float
    observed_successes: float
    observed_failures: float
    posterior_mean: float


class DefenseRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    code: str
    name: str
    description: str
    enabled: bool
    weight: float
    prior_strength: float
    event_mapping: list[str]
    levels: list[DefenseLevelRead]
    calibration: CalibrationRead | None = None


class DefensesResponse(BaseModel):
    items: list[DefenseRead]
