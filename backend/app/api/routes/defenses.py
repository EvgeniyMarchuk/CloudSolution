from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import db_session
from app.models.defense import DefenseFunction
from app.schemas.defense import DefensePayload, DefenseRead, DefensesResponse
from app.services.defense_service import DefenseService
from app.services.risk_engine import BayesianState

router = APIRouter(tags=['defenses'])


@router.get('/defenses', response_model=DefensesResponse)
def get_defenses(db: Session = Depends(db_session)) -> DefensesResponse:
    defenses = DefenseService.get_defenses(db)
    return DefensesResponse(items=[_to_response(item) for item in defenses])


@router.put('/defenses', response_model=DefensesResponse)
def put_defenses(payload: list[DefensePayload], db: Session = Depends(db_session)) -> DefensesResponse:
    updated = DefenseService.update_defenses(db, [item.model_dump() for item in payload])
    return DefensesResponse(items=[_to_response(item) for item in updated])


def _to_response(defense: DefenseFunction) -> DefenseRead:
    calibration_payload = None
    if defense.calibration is not None:
        posterior = BayesianState(defense.calibration.alpha, defense.calibration.beta).mean
        calibration_payload = {
            'alpha': defense.calibration.alpha,
            'beta': defense.calibration.beta,
            'observed_successes': defense.calibration.observed_successes,
            'observed_failures': defense.calibration.observed_failures,
            'posterior_mean': posterior,
        }

    payload = {
        'id': defense.id,
        'code': defense.code,
        'name': defense.name,
        'description': defense.description,
        'enabled': defense.enabled,
        'weight': defense.weight,
        'prior_strength': defense.prior_strength,
        'event_mapping': defense.event_mapping,
        'levels': sorted(defense.levels, key=lambda item: item.id),
        'calibration': calibration_payload,
    }
    return DefenseRead.model_validate(payload)
