from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.defaults import (
    DEFAULT_ASSETS,
    DEFAULT_DEFENSES,
    clone_default_global_config,
    clone_default_risk_model,
)
from app.models.asset import Asset
from app.models.config import ConfigEntry
from app.models.defense import DefenseCalibration, DefenseFunction, DefenseLevel
from app.services.risk_engine import BayesianCalibrator


def seed_defaults(db: Session) -> None:
    _seed_config(db)
    _seed_assets(db)
    _seed_defenses(db)
    db.commit()


def _seed_config(db: Session) -> None:
    existing = {item.key: item for item in db.scalars(select(ConfigEntry)).all()}
    if 'global_config' not in existing:
        db.add(ConfigEntry(key='global_config', value=clone_default_global_config()))
    if 'risk_model' not in existing:
        db.add(ConfigEntry(key='risk_model', value=clone_default_risk_model()))


def _seed_assets(db: Session) -> None:
    existing_names = {name for name, in db.execute(select(Asset.name)).all()}
    for asset in DEFAULT_ASSETS:
        if str(asset['name']) in existing_names:
            continue
        db.add(Asset(**asset))


def _seed_defenses(db: Session) -> None:
    existing = {d.code: d for d in db.scalars(select(DefenseFunction)).all()}

    for defense in DEFAULT_DEFENSES:
        code = str(defense['code'])
        if code in existing:
            continue

        item = DefenseFunction(
            code=code,
            name=str(defense['name']),
            description=str(defense['description']),
            enabled=True,
            weight=float(defense['weight']),
            prior_strength=float(defense['prior_strength']),
            event_mapping=list(defense['event_mapping']),
        )
        db.add(item)
        db.flush()

        levels = defense['levels']
        for level in levels:
            db.add(
                DefenseLevel(
                    defense_id=item.id,
                    name=str(level['name']),
                    weight=float(level['weight']),
                    success_probability=float(level['success_probability']),
                    damage_modifier=float(level.get('damage_modifier', 1.0)),
                    is_enabled=True,
                )
            )

        base_probability = _effective_probability(levels)
        prior = BayesianCalibrator.build_prior(base_probability, item.prior_strength)
        db.add(
            DefenseCalibration(
                defense_id=item.id,
                alpha=prior.alpha,
                beta=prior.beta,
                observed_successes=0.0,
                observed_failures=0.0,
            )
        )


def _effective_probability(levels: list[dict[str, object]]) -> float:
    total_weight = sum(float(level['weight']) for level in levels)
    if total_weight <= 0:
        return 0.5
    return sum(float(level['weight']) * float(level['success_probability']) for level in levels) / total_weight
