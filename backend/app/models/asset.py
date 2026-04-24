from __future__ import annotations

from sqlalchemy import Float, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base
from app.models.base import TimestampMixin


class Asset(TimestampMixin, Base):
    __tablename__ = 'assets'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(64), nullable=False)
    criticality: Mapped[float] = mapped_column(Float, nullable=False, default=0.7)
    damage_value: Mapped[float] = mapped_column(Float, nullable=False, default=100000.0)
    acceptable_risk: Mapped[float] = mapped_column(Float, nullable=False, default=0.2)
    metadata_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
