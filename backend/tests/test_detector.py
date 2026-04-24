from __future__ import annotations

from app.services.detector import TrafficRuleDetector
from app.services.simulator import TrafficSimulator


def test_detector_finds_port_scan() -> None:
    simulator = TrafficSimulator(seed=1)
    events = simulator.generate('port_scan', count=260)
    detector = TrafficRuleDetector()

    detections = detector.detect(events)
    types = {item.detection_type for item in detections}

    assert 'port_scan' in types


def test_detector_finds_ddos() -> None:
    simulator = TrafficSimulator(seed=9)
    events = simulator.generate('ddos', count=320)
    detector = TrafficRuleDetector()

    detections = detector.detect(events)
    types = {item.detection_type for item in detections}

    assert 'ddos_syn_flood' in types


def test_detector_finds_exfiltration_in_mixed() -> None:
    simulator = TrafficSimulator(seed=9)
    events = simulator.generate('mixed', count=300)
    detector = TrafficRuleDetector()

    detections = detector.detect(events)
    types = {item.detection_type for item in detections}
    assert 'exfiltration' in types
