from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from app.models.event import Incident, NetworkEvent
from app.schemas.event import TrafficEventIn
from app.services.alert_service import AlertService
from app.services.config_service import ConfigService
from app.services.defense_service import DefenseService, aggregate_failures
from app.services.detector import TrafficRuleDetector
from app.services.risk_service import RiskService

logger = logging.getLogger(__name__)


class EventPipeline:
    def __init__(self) -> None:
        self.risk_service = RiskService()

    def ingest_events(
        self,
        db: Session,
        events: list[TrafficEventIn],
        scenario: str | None = None,
        run_detection: bool = True,
    ) -> dict[str, Any]:
        if not events:
            snapshot = self.risk_service.recalculate(db)
            return {
                'ingested_events': 0,
                'generated_incidents': 0,
                'risk_snapshot_id': snapshot.id,
                'detected_types': [],
            }

        event_models = [self._to_model(event, scenario) for event in events]
        db.add_all(event_models)
        db.flush()
        logger.info('Ingested %s network events (scenario=%s)', len(event_models), scenario)

        incidents: list[Incident] = []
        global_config: dict[str, Any] = {}
        if run_detection:
            config = ConfigService.get_config(db)
            global_config = dict(config.get('global_config', {}))
            detector_thresholds = dict(global_config.get('detector_thresholds', {}))
            batch_events = [self._event_to_dict(event) for event in event_models]
            detections = self._run_detection(detector_thresholds=detector_thresholds, batch_events=batch_events)
            logger.info('Detector produced %s findings', len(detections))
            for detection in detections:
                incident = Incident(
                    detection_type=detection.detection_type,
                    confidence=detection.confidence,
                    severity=detection.severity,
                    source_ip=detection.source_ip,
                    target_ip=detection.target_ip,
                    window_start=detection.window_start,
                    window_end=detection.window_end,
                    features=detection.features,
                    related_defenses=detection.related_defenses,
                    risk_contribution=detection.risk_contribution,
                    status='open',
                )
                db.add(incident)
                db.flush()
                incidents.append(incident)

                if incident.severity in {'warning', 'critical'}:
                    AlertService.create_alert(
                        db,
                        level=incident.severity,
                        message=f"{incident.detection_type} detected (confidence={incident.confidence:.2f})",
                        incident_id=incident.id,
                    )

        db.commit()

        if run_detection:
            bayesian_config = dict(global_config.get('bayesian', {}))
            failures = aggregate_failures(
                [
                    {
                        'confidence': incident.confidence,
                        'related_defenses': incident.related_defenses,
                    }
                    for incident in incidents
                ]
            )
            benign_events = max(0, len(events) - len(incidents))
            DefenseService.apply_observations(
                db,
                failures,
                benign_events,
                decay_factor=float(bayesian_config.get('decay_factor', 0.97)),
                benign_weight=float(bayesian_config.get('benign_weight', 0.006)),
                impacted_success_discount=float(bayesian_config.get('impacted_success_discount', 0.3)),
                failure_weight=float(bayesian_config.get('failure_weight', 1.4)),
            )

        snapshot = self.risk_service.recalculate(db, triggered_incident_ids=[incident.id for incident in incidents])
        logger.info(
            'Risk snapshot %s after ingest: attack_probability=%.4f risk=%.2f',
            snapshot.id,
            snapshot.attack_probability,
            snapshot.risk_value,
        )
        return {
            'ingested_events': len(event_models),
            'generated_incidents': len(incidents),
            'risk_snapshot_id': snapshot.id,
            'detected_types': sorted({incident.detection_type for incident in incidents}),
        }

    def _run_detection(self, detector_thresholds: dict[str, Any], batch_events: list[dict[str, Any]]) -> list[Any]:
        detector = TrafficRuleDetector(thresholds=detector_thresholds)
        return detector.detect(batch_events)

    @staticmethod
    def _to_model(event: TrafficEventIn, scenario: str | None = None) -> NetworkEvent:
        return NetworkEvent(
            timestamp=event.timestamp,
            source_ip=event.source_ip,
            destination_ip=event.destination_ip,
            source_port=event.source_port,
            destination_port=event.destination_port,
            protocol=event.protocol,
            service=event.service,
            packets=event.packets,
            bytes=event.bytes,
            duration_sec=event.duration_sec,
            syn_count=event.syn_count,
            ack_count=event.ack_count,
            rst_count=event.rst_count,
            failed_connections=event.failed_connections,
            request_signature=event.request_signature,
            entropy_score=event.entropy_score,
            is_internal_source=event.is_internal_source,
            is_internal_destination=event.is_internal_destination,
            scenario=scenario or event.scenario,
            raw=event.raw,
        )

    @staticmethod
    def _event_to_dict(event: NetworkEvent) -> dict[str, Any]:
        return {
            'timestamp': event.timestamp,
            'source_ip': event.source_ip,
            'destination_ip': event.destination_ip,
            'source_port': event.source_port,
            'destination_port': event.destination_port,
            'protocol': event.protocol,
            'service': event.service,
            'packets': event.packets,
            'bytes': event.bytes,
            'duration_sec': event.duration_sec,
            'syn_count': event.syn_count,
            'ack_count': event.ack_count,
            'rst_count': event.rst_count,
            'failed_connections': event.failed_connections,
            'request_signature': event.request_signature,
            'entropy_score': event.entropy_score,
            'is_internal_source': event.is_internal_source,
            'is_internal_destination': event.is_internal_destination,
        }
