from __future__ import annotations

from sqlalchemy import Boolean, Float, ForeignKey, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import TimestampMixin


class DefenseFunction(TimestampMixin, Base):
    __tablename__ = 'defense_functions'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(String(512), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    prior_strength: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    event_mapping: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    levels: Mapped[list['DefenseLevel']] = relationship('DefenseLevel', back_populates='defense', cascade='all, delete-orphan')
    calibration: Mapped['DefenseCalibration | None'] = relationship(
        'DefenseCalibration', back_populates='defense', uselist=False, cascade='all, delete-orphan'
    )


class DefenseLevel(TimestampMixin, Base):
    __tablename__ = 'defense_levels'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    defense_id: Mapped[int] = mapped_column(ForeignKey('defense_functions.id', ondelete='CASCADE'), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False)
    success_probability: Mapped[float] = mapped_column(Float, nullable=False)
    damage_modifier: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    defense: Mapped[DefenseFunction] = relationship('DefenseFunction', back_populates='levels')

    __table_args__ = (UniqueConstraint('defense_id', 'name', name='uq_defense_levels_name'),)


class DefenseCalibration(TimestampMixin, Base):
    __tablename__ = 'defense_calibrations'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    defense_id: Mapped[int] = mapped_column(
        ForeignKey('defense_functions.id', ondelete='CASCADE'), nullable=False, unique=True, index=True
    )
    alpha: Mapped[float] = mapped_column(Float, nullable=False)
    beta: Mapped[float] = mapped_column(Float, nullable=False)
    observed_successes: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    observed_failures: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    defense: Mapped[DefenseFunction] = relationship('DefenseFunction', back_populates='calibration')


Index('ix_defense_levels_defense_enabled', DefenseLevel.defense_id, DefenseLevel.is_enabled)
