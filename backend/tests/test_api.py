from __future__ import annotations

from datetime import datetime, timezone

from app.api.routes.alerts import get_alerts
from app.api.routes.assets import create_asset, get_assets
from app.api.routes.config import get_config
from app.api.routes.defenses import get_defenses
from app.api.routes.events import get_events, import_events
from app.api.routes.health import health
from app.api.routes.risk import current_risk
from app.schemas.asset import AssetCreate
from app.schemas.event import EventImportRequest


def test_health_and_assets(db_session) -> None:
    h = health()
    assert h['status'] == 'ok'

    assets = get_assets(db=db_session)
    assert len(assets) >= 5


def test_core_api_handlers(db_session) -> None:
    config = get_config(db=db_session)
    assert 'global_config' in config.model_dump()

    defenses = get_defenses(db=db_session)
    assert len(defenses.items) == 10

    now = datetime.now(timezone.utc)
    payload = EventImportRequest(
        format='json',
        events=[
            {
                'timestamp': now,
                'source_ip': '10.0.0.10',
                'destination_ip': '10.0.0.20',
                'source_port': 50000,
                'destination_port': 443,
                'protocol': 'TCP',
                'service': 'http',
                'packets': 5,
                'bytes': 2048,
                'duration_sec': 0.12,
                'syn_count': 1,
                'ack_count': 1,
                'rst_count': 0,
                'failed_connections': 0,
                'request_signature': 'ok',
                'entropy_score': 2.1,
                'is_internal_source': True,
                'is_internal_destination': True,
                'raw': {'test': True},
            }
        ],
        run_detection=True,
    )
    imported = import_events(payload=payload, db=db_session)
    assert imported.ingested_events == 1

    events = get_events(db=db_session, limit=50, include_incidents=True)
    assert len(events.network_events) >= 1

    risk = current_risk(db=db_session)
    assert 0.0 <= risk.snapshot.attack_probability <= 1.0
    asset_breakdown = risk.snapshot.notes.get('asset_breakdown')
    assert isinstance(asset_breakdown, list)
    assert len(asset_breakdown) >= 1
    assert abs(sum(float(item['asset_risk']) for item in asset_breakdown) - risk.snapshot.risk_value) < 1e-2

    alerts = get_alerts(db=db_session, limit=100, active_only=False)
    assert alerts.items is not None


def test_asset_create_handler(db_session) -> None:
    created = create_asset(
        payload=AssetCreate(
            name='Test Asset',
            asset_type='service',
            criticality=0.7,
            damage_value=50000,
            acceptable_risk=0.2,
            metadata_json={'owner': 'qa'},
        ),
        db=db_session,
    )
    assert created.id > 0

    assets = get_assets(db=db_session)
    assert any(item.name == 'Test Asset' for item in assets)
