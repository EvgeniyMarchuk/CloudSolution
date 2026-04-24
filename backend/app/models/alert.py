from __future__ import annotations

from sqlalchemy import Boolean, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin


class Alert(TimestampMixin, Base):
    __tablename__ = 'alerts'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    incident_id: Mapped[int | None] = mapped_column(ForeignKey('incidents.id', ondelete='SET NULL'))
    risk_snapshot_id: Mapped[int | None] = mapped_column(ForeignKey('risk_snapshots.id', ondelete='SET NULL'))
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    incident: Mapped['Incident | None'] = relationship('Incident', back_populates='alerts')
    risk_snapshot: Mapped['RiskSnapshot | None'] = relationship('RiskSnapshot', back_populates='alerts')


Index('ix_alerts_created_level', Alert.created_at, Alert.level)
