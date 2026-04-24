from __future__ import annotations

from pydantic import BaseModel, Field


class ConfigPayload(BaseModel):
    global_config: dict[str, object] = Field(default_factory=dict)
    risk_model: dict[str, object] = Field(default_factory=dict)


class ConfigResponse(ConfigPayload):
    pass
