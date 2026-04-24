from __future__ import annotations

from sqlalchemy import Float, Index, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin


class RiskSnapshot(TimestampMixin, Base):
    __tablename__ = 'risk_snapshots'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    protection_probability: Mapped[float] = mapped_column(Float, nullable=False)
    attack_probability: Mapped[float] = mapped_column(Float, nullable=False)
    expected_damage: Mapped[float] = mapped_column(Float, nullable=False)
    risk_value: Mapped[float] = mapped_column(Float, nullable=False)
    acceptable_attack_probability: Mapped[float] = mapped_column(Float, nullable=False)
    reserve_margin: Mapped[float] = mapped_column(Float, nullable=False)
    status_color: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    defense_breakdown: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    triggered_incident_ids: Mapped[list[int]] = mapped_column(JSON, nullable=False, default=list)
    notes: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)

    alerts: Mapped[list['Alert']] = relationship('Alert', back_populates='risk_snapshot')


Index('ix_risk_snapshots_created_status', RiskSnapshot.created_at, RiskSnapshot.status_color)
