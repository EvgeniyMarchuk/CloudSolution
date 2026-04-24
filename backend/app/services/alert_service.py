from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.alert import Alert


class AlertService:
    @staticmethod
    def create_alert(
        db: Session,
        *,
        level: str,
        message: str,
        incident_id: int | None = None,
        risk_snapshot_id: int | None = None,
    ) -> Alert:
        alert = Alert(
            level=level,
            message=message,
            incident_id=incident_id,
            risk_snapshot_id=risk_snapshot_id,
            is_active=True,
        )
        db.add(alert)
        db.flush()
        return alert

    @staticmethod
    def list_alerts(db: Session, limit: int = 200, active_only: bool = False) -> list[Alert]:
        query = select(Alert).order_by(Alert.created_at.desc()).limit(limit)
        if active_only:
            query = query.where(Alert.is_active.is_(True))
        return list(db.scalars(query))
