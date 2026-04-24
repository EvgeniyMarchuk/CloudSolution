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

        assets = db.scalars(select(Asset).order_by(Asset.id.asc())).all()
        expected_damage = self._expected_damage(assets)
        result = self.engine.compute(
            structure=structure,
            defenses=defense_inputs,
            acceptable_attack_probability=acceptable_attack_probability,
            expected_damage=expected_damage,
        )
        asset_breakdown = self._asset_breakdown(assets, attack_probability=float(result['attack_probability']))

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
                'asset_breakdown': asset_breakdown,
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
    def _expected_damage(assets: list[Asset]) -> float:
        if not assets:
            return 100000.0

        damage = 0.0
        for asset in assets:
            damage += float(asset.damage_value) * float(asset.criticality)
        return damage

    @staticmethod
    def _asset_breakdown(assets: list[Asset], attack_probability: float) -> list[dict[str, float | str | int]]:
        if not assets:
            return []

        breakdown: list[dict[str, float | str | int]] = []
        for asset in assets:
            weighted_damage = float(asset.damage_value) * float(asset.criticality)
            asset_risk = attack_probability * weighted_damage
            acceptable_risk = max(0.0, min(1.0, float(asset.acceptable_risk)))
            ratio = attack_probability / max(1e-6, acceptable_risk)

            status_color = 'green'
            if ratio >= 1.0:
                status_color = 'red'
            elif ratio >= 0.75:
                status_color = 'yellow'

            breakdown.append(
                {
                    'asset_id': int(asset.id),
                    'asset_name': str(asset.name),
                    'asset_type': str(asset.asset_type),
                    'criticality': float(asset.criticality),
                    'damage_value': float(asset.damage_value),
                    'weighted_damage': weighted_damage,
                    'acceptable_risk': acceptable_risk,
                    'attack_probability': attack_probability,
                    'asset_risk': asset_risk,
                    'risk_ratio': ratio,
                    'status_color': status_color,
                }
            )

        breakdown.sort(key=lambda item: float(item['asset_risk']), reverse=True)
        return breakdown
