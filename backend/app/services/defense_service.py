from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.models.defense import DefenseCalibration, DefenseFunction, DefenseLevel
from app.services.risk_engine import BayesianCalibrator, BayesianState


class DefenseService:
    @staticmethod
    def _level_probability(defense: DefenseFunction) -> float:
        levels = [level for level in defense.levels if level.is_enabled]
        if not levels:
            return 0.0

        total_weight = sum(max(0.0, float(level.weight)) for level in levels)
        if total_weight <= 0:
            return 0.0

        return sum(max(0.0, float(level.weight)) * float(level.success_probability) for level in levels) / total_weight

    @staticmethod
    def get_defenses(db: Session) -> list[DefenseFunction]:
        return list(
            db.scalars(
                select(DefenseFunction)
                .options(joinedload(DefenseFunction.levels), joinedload(DefenseFunction.calibration))
                .order_by(DefenseFunction.id)
            ).unique()
        )

    @staticmethod
    def effective_probability(defense: DefenseFunction) -> float:
        level_probability = DefenseService._level_probability(defense)

        if defense.calibration is None:
            prior = BayesianCalibrator.build_prior(level_probability, defense.prior_strength)
            return prior.mean

        calibrated = BayesianState(alpha=defense.calibration.alpha, beta=defense.calibration.beta).mean
        return calibrated

    @staticmethod
    def update_defenses(db: Session, payload: list[dict[str, object]]) -> list[DefenseFunction]:
        existing = {item.code: item for item in DefenseService.get_defenses(db)}

        for item in payload:
            code = str(item['code'])
            defense = existing.get(code)
            if defense is None:
                defense = DefenseFunction(code=code)
                db.add(defense)
                db.flush()
                existing[code] = defense

            defense.name = str(item['name'])
            defense.description = str(item['description'])
            defense.enabled = bool(item.get('enabled', True))
            defense.weight = float(item.get('weight', 1.0))
            defense.prior_strength = float(item.get('prior_strength', 10.0))
            defense.event_mapping = list(item.get('event_mapping', []))

            level_payloads = list(item.get('levels', []))
            current_levels = {level.name: level for level in defense.levels}
            for level_data in level_payloads:
                level_name = str(level_data['name'])
                level = current_levels.get(level_name)
                if level is None:
                    level = DefenseLevel(defense_id=defense.id, name=level_name)
                    db.add(level)

                level.weight = float(level_data.get('weight', 0.0))
                level.success_probability = float(level_data.get('success_probability', 0.0))
                level.damage_modifier = float(level_data.get('damage_modifier', 1.0))
                level.is_enabled = bool(level_data.get('is_enabled', True))

            if defense.calibration is None:
                p = DefenseService.effective_probability_without_calibration(level_payloads)
                prior = BayesianCalibrator.build_prior(p, defense.prior_strength)
                db.add(
                    DefenseCalibration(
                        defense_id=defense.id,
                        alpha=prior.alpha,
                        beta=prior.beta,
                        observed_successes=0.0,
                        observed_failures=0.0,
                    )
                )

        db.commit()
        return DefenseService.get_defenses(db)

    @staticmethod
    def apply_observations(
        db: Session,
        failures_by_defense: dict[str, float],
        benign_events_count: int,
        decay_factor: float = 0.97,
        benign_weight: float = 0.015,
        impacted_success_discount: float = 0.35,
        failure_weight: float = 1.0,
    ) -> None:
        defenses = DefenseService.get_defenses(db)
        if not defenses:
            return

        decay = min(0.999, max(0.0, decay_factor))
        benign_scale = max(0.0, benign_weight)
        impacted_discount = min(1.0, max(0.0, impacted_success_discount))
        failure_scale = max(0.0, failure_weight)

        failure_codes = set(failures_by_defense)

        for defense in defenses:
            base_probability = DefenseService._level_probability(defense)
            prior = BayesianCalibrator.build_prior(base_probability, defense.prior_strength)

            if defense.calibration is None:
                defense.calibration = DefenseCalibration(
                    defense_id=defense.id,
                    alpha=prior.alpha,
                    beta=prior.beta,
                    observed_successes=0.0,
                    observed_failures=0.0,
                )
                db.add(defense.calibration)

            calibration = defense.calibration
            assert calibration is not None

            failures = float(failures_by_defense.get(defense.code, 0.0)) * failure_scale
            successes = max(0.0, benign_events_count * benign_scale)
            if defense.code in failure_codes:
                successes *= impacted_discount

            retained_alpha = prior.alpha + decay * max(0.0, calibration.alpha - prior.alpha)
            retained_beta = prior.beta + decay * max(0.0, calibration.beta - prior.beta)
            updated = BayesianCalibrator.update(BayesianState(retained_alpha, retained_beta), successes, failures)
            calibration.alpha = updated.alpha
            calibration.beta = updated.beta
            calibration.observed_successes = calibration.observed_successes * decay + successes
            calibration.observed_failures = calibration.observed_failures * decay + failures

        db.commit()

    @staticmethod
    def effective_probability_without_calibration(level_payloads: list[dict[str, object]]) -> float:
        enabled_levels = [level for level in level_payloads if bool(level.get('is_enabled', True))]
        total_weight = sum(float(level.get('weight', 0.0)) for level in enabled_levels)
        if total_weight <= 0:
            return 0.5
        return (
            sum(float(level.get('weight', 0.0)) * float(level.get('success_probability', 0.0)) for level in enabled_levels)
            / total_weight
        )


def aggregate_failures(incidents: list[dict[str, object]]) -> dict[str, float]:
    totals: dict[str, float] = defaultdict(float)
    for incident in incidents:
        confidence = float(incident.get('confidence', 0.0))
        for code in incident.get('related_defenses', []):
            totals[str(code)] += confidence
    return totals
