from __future__ import annotations

import logging
import time

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.logging import configure_logging
from app.services.bootstrap import seed_defaults
from app.services.risk_service import RiskService

settings = get_settings()
logger = logging.getLogger('risk-worker')


def run() -> None:
    configure_logging()
    risk_service = RiskService()
    logger.info('Worker started with interval=%ss', settings.worker_interval_sec)

    while True:
        try:
            with SessionLocal() as db:
                seed_defaults(db)
                snapshot = risk_service.recalculate(db)
                logger.info(
                    'Risk snapshot=%s attack_probability=%.4f risk=%.2f status=%s',
                    snapshot.id,
                    snapshot.attack_probability,
                    snapshot.risk_value,
                    snapshot.status_color,
                )
        except Exception as exc:  # pragma: no cover - operational path
            logger.exception('Worker iteration failed: %s', exc)

        time.sleep(settings.worker_interval_sec)


if __name__ == '__main__':
    run()
