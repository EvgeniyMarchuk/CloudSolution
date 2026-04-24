from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

TEST_DB_PATH = Path(__file__).resolve().parent / 'test.db'
PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

os.environ['DATABASE_URL'] = f'sqlite+pysqlite:///{TEST_DB_PATH}'
os.environ['LOG_LEVEL'] = 'WARNING'

from app.core.database import Base, SessionLocal, engine  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Incident, NetworkEvent  # noqa: E402
from app.models.risk import RiskSnapshot  # noqa: E402
from app.services.bootstrap import seed_defaults  # noqa: E402


@pytest.fixture(scope='session', autouse=True)
def setup_database() -> None:
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_defaults(db)
    yield
    Base.metadata.drop_all(bind=engine)
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()


@pytest.fixture()
def db_session(setup_database: None):
    with SessionLocal() as db:
        db.query(Alert).delete()
        db.query(Incident).delete()
        db.query(NetworkEvent).delete()
        db.query(RiskSnapshot).delete()
        db.commit()

        yield db
