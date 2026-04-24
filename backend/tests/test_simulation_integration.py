from __future__ import annotations

from app.api.routes.alerts import get_alerts
from app.api.routes.risk import risk_history
from app.api.routes.simulate import simulate


def test_simulation_flow(db_session) -> None:
    result = simulate(scenario='mixed', db=db_session, count=280)
    assert result.ingested_events > 0
    assert result.generated_incidents >= 1

    history = risk_history(db=db_session, limit=5)
    assert len(history.items) >= 1

    alerts = get_alerts(db=db_session, limit=20, active_only=False)
    assert len(alerts.items) >= 1
