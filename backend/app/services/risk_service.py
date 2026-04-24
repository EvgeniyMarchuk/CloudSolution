from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.asset import Asset
from app.models.risk import RiskSnapshot
from app.services.alert_service import AlertService
from app.services.config_service import ConfigService
from app.services.defense_service import DefenseService
from app.services.risk_engine import DefenseInput, LogicalProbabilisticEngine

logger = logging.getLogger(__name__)


class RiskService:
    def __init__(self) -> None:
        self.engine = LogicalProbabilisticEngine()

    def latest_snapshot(self, db: Session) -> RiskSnapshot | None:
        return db.scalar(select(RiskSnapshot).order_by(RiskSnapshot.created_at.desc()))

    def history(self, db: Session, limit: int = 200) -> list[RiskSnapshot]:
        return list(db.scalars(select(RiskSnapshot).order_by(RiskSnapshot.created_at.desc()).limit(limit)))

    def recalculate(self, db: Session, triggered_incident_ids: list[int] | None = None) -> RiskSnapshot:
        config = ConfigService.get_config(db)
        global_config = config['global_config']
        risk_model = config['risk_model']

        structure = dict(risk_model.get('logical_structure', {'type': 'AND', 'children': []}))
        acceptable_attack_probability = float(global_config.get('acceptable_attack_probability', 0.18))

        defenses = [item for item in DefenseService.get_defenses(db) if item.enabled]
        defense_inputs = [
            DefenseInput(code=item.code, name=item.name, probability=DefenseService.effective_probability(item))
            for item in defenses
        ]

        expected_damage = self._expected_damage(db)
        result = self.engine.compute(
            structure=structure,
            defenses=defense_inputs,
            acceptable_attack_probability=acceptable_attack_probability,
            expected_damage=expected_damage,
        )

        snapshot = RiskSnapshot(
            protection_probability=float(result['protection_probability']),
            attack_probability=float(result['attack_probability']),
            expected_damage=expected_damage,
            risk_value=float(result['risk_value']),
            acceptable_attack_probability=acceptable_attack_probability,
            reserve_margin=float(result['reserve_margin']),
            status_color=str(result['status_color']),
            defense_breakdown=list(result['defense_breakdown']),
            triggered_incident_ids=triggered_incident_ids or [],
            notes={
                'coefficients': result['coefficients'],
                'variables': result['variables'],
                'structural_probability': result['structural_probability'],
            },
        )

        db.add(snapshot)
        db.flush()

        ratio = snapshot.attack_probability / max(1e-6, snapshot.acceptable_attack_probability)
        thresholds = dict(global_config.get('alert_thresholds', {}))
        warning_ratio = float(thresholds.get('warning_risk_ratio', 0.75))
        critical_ratio = float(thresholds.get('critical_risk_ratio', 1.0))

        if ratio >= critical_ratio or snapshot.status_color == 'red':
            AlertService.create_alert(
                db,
                level='critical',
                message=f'Risk threshold exceeded: attack_probability={snapshot.attack_probability:.3f}',
                risk_snapshot_id=snapshot.id,
            )
        elif ratio >= warning_ratio or snapshot.status_color == 'yellow':
            AlertService.create_alert(
                db,
                level='warning',
                message=f'Risk approaching threshold: attack_probability={snapshot.attack_probability:.3f}',
                risk_snapshot_id=snapshot.id,
            )

        db.commit()
        db.refresh(snapshot)
        logger.info(
            'Recalculated risk snapshot=%s protect=%.4f attack=%.4f reserve=%.4f status=%s',
            snapshot.id,
            snapshot.protection_probability,
            snapshot.attack_probability,
            snapshot.reserve_margin,
            snapshot.status_color,
        )
        return snapshot

    @staticmethod
    def _expected_damage(db: Session) -> float:
        assets = db.scalars(select(Asset)).all()
        if not assets:
            return 100000.0

        damage = 0.0
        for asset in assets:
            damage += float(asset.damage_value) * float(asset.criticality)
        return damage
