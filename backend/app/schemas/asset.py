from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class AssetBase(BaseModel):
    name: str = Field(min_length=2, max_length=128)
    asset_type: str = Field(min_length=2, max_length=64)
    criticality: float = Field(ge=0.0, le=1.0)
    damage_value: float = Field(gt=0.0)
    acceptable_risk: float = Field(ge=0.0, le=1.0)
    metadata_json: dict[str, object] = Field(default_factory=dict)


class AssetCreate(AssetBase):
    pass


class AssetRead(AssetBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime
