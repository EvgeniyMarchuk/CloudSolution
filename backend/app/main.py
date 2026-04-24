from __future__ import annotations

from fastapi import FastAPI

from app.api.routes.alerts import router as alerts_router
from app.api.routes.assets import router as assets_router
from app.api.routes.config import router as config_router
from app.api.routes.defenses import router as defenses_router
from app.api.routes.events import router as events_router
from app.api.routes.health import router as health_router
from app.api.routes.risk import router as risk_router
from app.api.routes.simulate import router as simulate_router
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.logging import configure_logging
from app.models import *  # noqa: F401,F403
from app.services.bootstrap import seed_defaults

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description='Prototype cloud risk monitoring system with logical-probabilistic risk engine.',
)


@app.on_event('startup')
def startup_event() -> None:
    configure_logging()
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_defaults(db)


@app.get('/')
def root() -> dict[str, str]:
    return {'message': 'Cloud Risk Monitor API'}


app.include_router(health_router)
app.include_router(assets_router)
app.include_router(events_router)
app.include_router(risk_router)
app.include_router(simulate_router)
app.include_router(alerts_router)
app.include_router(config_router)
app.include_router(defenses_router)
