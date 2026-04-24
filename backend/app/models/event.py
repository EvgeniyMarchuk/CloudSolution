from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin


class NetworkEvent(TimestampMixin, Base):
    __tablename__ = 'network_events'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, default='TCP')
    service: Mapped[str | None] = mapped_column(String(64))
    packets: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    syn_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ack_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rst_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_connections: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    request_signature: Mapped[str | None] = mapped_column(String(128))
    entropy_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    is_internal_source: Mapped[bool] = mapped_column(nullable=False, default=False)
    is_internal_destination: Mapped[bool] = mapped_column(nullable=False, default=False)
    scenario: Mapped[str | None] = mapped_column(String(64), index=True)
    raw: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)


class Incident(TimestampMixin, Base):
    __tablename__ = 'incidents'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    detection_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    target_ip: Mapped[str | None] = mapped_column(String(64), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    features: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    related_defenses: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    risk_contribution: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default='open', index=True)
    notes: Mapped[str | None] = mapped_column(Text)

    alerts: Mapped[list['Alert']] = relationship('Alert', back_populates='incident')


Index('ix_network_events_time_src_dst', NetworkEvent.timestamp, NetworkEvent.source_ip, NetworkEvent.destination_ip)
Index('ix_incidents_time_type', Incident.window_end, Incident.detection_type)
