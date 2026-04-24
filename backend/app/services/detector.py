from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from math import log2
from typing import Any


DEFAULT_DEFENSE_MAP: dict[str, list[str]] = {
    'port_scan': ['fw', 'ids_ips', 'segmentation'],
    'brute_force': ['auth_hardening', 'rate_limit', 'anomaly_monitor'],
    'ddos_syn_flood': ['fw', 'rate_limit', 'backup_ir'],
    'dns_anomaly': ['dns_protection', 'anomaly_monitor', 'dlp'],
    'internal_anomaly': ['endpoint_edr', 'anomaly_monitor', 'segmentation'],
    'lateral_movement': ['segmentation', 'endpoint_edr', 'auth_hardening'],
    'exfiltration': ['dlp', 'dns_protection', 'backup_ir'],
}

RISK_MULTIPLIER: dict[str, float] = {
    'port_scan': 0.8,
    'brute_force': 1.1,
    'ddos_syn_flood': 1.2,
    'dns_anomaly': 0.9,
    'internal_anomaly': 1.0,
    'lateral_movement': 1.3,
    'exfiltration': 1.4,
}

LATERAL_PORTS = {22, 139, 445, 3389, 5985}
AUTH_PORTS = {22, 389, 636, 443}
DNS_PORT = 53
HTTP_PORTS = {80, 443}
SSH_PORT = 22
RDP_PORT = 3389


@dataclass(slots=True)
class Detection:
    detection_type: str
    confidence: float
    severity: str
    source_ip: str | None
    target_ip: str | None
    window_start: datetime
    window_end: datetime
    features: dict[str, Any]
    related_defenses: list[str]
    risk_contribution: float


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, value))


def _entropy(values: list[int | str]) -> float:
    if not values:
        return 0.0
    counter = Counter(values)
    total = len(values)
    ent = 0.0
    for count in counter.values():
        probability = count / total
        ent -= probability * log2(probability)
    return ent


def _as_number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


class TrafficRuleDetector:
    def __init__(self, thresholds: dict[str, Any] | None = None) -> None:
        self.thresholds = thresholds or {}

    def extract_features(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        if not events:
            now = datetime.now(timezone.utc)
            return {
                'window_start': now,
                'window_end': now,
                'window_seconds': 1.0,
                'packet_count': 0,
                'byte_count': 0,
                'avg_packet_size': 0.0,
                'avg_flow_duration': 0.0,
                'new_connection_rate': 0.0,
                'syn_ratio': 0.0,
                'ack_ratio': 0.0,
                'rst_ratio': 0.0,
                'failed_connections': 0,
                'port_entropy': 0.0,
                'unique_sources': 0,
                'unique_destinations': 0,
                'dns_spike': 0,
                'http_spike': 0,
                'ssh_spike': 0,
                'rdp_spike': 0,
                'repeat_ratio': 0.0,
                'outbound_bytes': 0,
                'internal_bytes': 0,
                'entropy_avg': 0.0,
            }

        timestamps = sorted(self._parse_datetime(e.get('timestamp')) for e in events)
        window_start = timestamps[0]
        window_end = timestamps[-1]
        window_seconds = max(1.0, (window_end - window_start).total_seconds())

        packet_count = sum(int(e.get('packets', 0)) for e in events)
        byte_count = sum(int(e.get('bytes', 0)) for e in events)
        avg_packet_size = byte_count / max(1, packet_count)
        avg_flow_duration = sum(_as_number(e.get('duration_sec')) for e in events) / max(1, len(events))

        connections = {
            (e.get('source_ip'), e.get('destination_ip'), e.get('destination_port'), e.get('protocol')) for e in events
        }
        new_connection_rate = len(connections) / window_seconds

        syn_count = sum(int(e.get('syn_count', 0)) for e in events)
        ack_count = sum(int(e.get('ack_count', 0)) for e in events)
        rst_count = sum(int(e.get('rst_count', 0)) for e in events)
        flags_total = max(1, syn_count + ack_count + rst_count)

        failed_connections = sum(int(e.get('failed_connections', 0)) for e in events)
        dst_ports = [int(p) for p in (e.get('destination_port') for e in events) if p is not None]

        unique_sources = len({e.get('source_ip') for e in events if e.get('source_ip')})
        unique_destinations = len({e.get('destination_ip') for e in events if e.get('destination_ip')})

        dns_events = [e for e in events if int(e.get('destination_port') or 0) == DNS_PORT or e.get('service') == 'dns']
        http_events = [e for e in events if int(e.get('destination_port') or 0) in HTTP_PORTS or e.get('service') == 'http']
        ssh_events = [e for e in events if int(e.get('destination_port') or 0) == SSH_PORT or e.get('service') == 'ssh']
        rdp_events = [e for e in events if int(e.get('destination_port') or 0) == RDP_PORT or e.get('service') == 'rdp']

        signature_values = [e.get('request_signature') for e in events if e.get('request_signature')]
        repeated = sum(count for count in Counter(signature_values).values() if count > 1)
        repeat_ratio = repeated / max(1, len(events))

        outbound_bytes = sum(
            int(e.get('bytes', 0))
            for e in events
            if bool(e.get('is_internal_source')) and not bool(e.get('is_internal_destination'))
        )
        internal_bytes = sum(
            int(e.get('bytes', 0))
            for e in events
            if bool(e.get('is_internal_source')) and bool(e.get('is_internal_destination'))
        )

        entropy_scores = [_as_number(e.get('entropy_score')) for e in events]
        entropy_avg = sum(entropy_scores) / max(1, len(entropy_scores))

        return {
            'window_start': window_start,
            'window_end': window_end,
            'window_seconds': window_seconds,
            'packet_count': packet_count,
            'byte_count': byte_count,
            'avg_packet_size': avg_packet_size,
            'avg_flow_duration': avg_flow_duration,
            'new_connection_rate': new_connection_rate,
            'syn_ratio': syn_count / flags_total,
            'ack_ratio': ack_count / flags_total,
            'rst_ratio': rst_count / flags_total,
            'failed_connections': failed_connections,
            'port_entropy': _entropy(dst_ports),
            'unique_sources': unique_sources,
            'unique_destinations': unique_destinations,
            'dns_spike': len(dns_events),
            'http_spike': len(http_events),
            'ssh_spike': len(ssh_events),
            'rdp_spike': len(rdp_events),
            'repeat_ratio': repeat_ratio,
            'outbound_bytes': outbound_bytes,
            'internal_bytes': internal_bytes,
            'entropy_avg': entropy_avg,
            'packet_rate': packet_count / window_seconds,
        }

    def detect(self, events: list[dict[str, Any]]) -> list[Detection]:
        features = self.extract_features(events)
        detections: list[Detection] = []

        if not events:
            return detections

        detections.extend(self._detect_port_scan(events, features))
        detections.extend(self._detect_brute_force(events, features))
        detections.extend(self._detect_ddos(events, features))
        detections.extend(self._detect_dns_anomaly(events, features))
        detections.extend(self._detect_internal_anomaly(events, features))
        detections.extend(self._detect_lateral_movement(events, features))
        detections.extend(self._detect_exfiltration(events, features))

        return detections

    def _detect_port_scan(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        threshold_ports = int(self.thresholds.get('port_scan_ports', 18))
        threshold_failures = int(self.thresholds.get('port_scan_failed_connections', 8))

        ports_by_source: dict[str, set[int]] = defaultdict(set)
        failures_by_source: Counter[str] = Counter()
        for event in events:
            source = str(event.get('source_ip', ''))
            port = event.get('destination_port')
            if source and port is not None:
                ports_by_source[source].add(int(port))
            failures_by_source[source] += int(event.get('failed_connections', 0))

        if not ports_by_source:
            return []

        top_source = max(ports_by_source, key=lambda src: len(ports_by_source[src]))
        distinct_ports = len(ports_by_source[top_source])
        failed = failures_by_source[top_source]

        if distinct_ports < threshold_ports and failed < threshold_failures:
            return []

        confidence = _clamp01(0.55 * (distinct_ports / max(1, threshold_ports)) + 0.45 * (failed / max(1, threshold_failures)))
        return [
            self._build_detection(
                'port_scan',
                confidence,
                source_ip=top_source,
                target_ip=None,
                features=features,
            )
        ]

    def _detect_brute_force(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        threshold_failures = int(self.thresholds.get('bruteforce_failures', 20))
        threshold_attempts = int(self.thresholds.get('bruteforce_attempts', 30))

        auth_events = [
            e
            for e in events
            if int(e.get('destination_port') or 0) in AUTH_PORTS
            or (str(e.get('service') or '').lower() in {'auth', 'login', 'idp'})
        ]
        if not auth_events:
            return []

        failures = sum(int(e.get('failed_connections', 0)) for e in auth_events)
        attempts = len(auth_events)
        if failures < threshold_failures or attempts < threshold_attempts:
            return []

        by_source = Counter(str(e.get('source_ip', '')) for e in auth_events)
        top_source = by_source.most_common(1)[0][0] if by_source else None
        target = Counter(str(e.get('destination_ip', '')) for e in auth_events).most_common(1)[0][0]

        confidence = _clamp01(0.5 * (failures / threshold_failures) + 0.5 * (attempts / threshold_attempts))
        return [self._build_detection('brute_force', confidence, top_source, target, features)]

    def _detect_ddos(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        packet_rate_threshold = float(self.thresholds.get('ddos_packet_rate', 450))
        syn_ratio_threshold = float(self.thresholds.get('ddos_syn_ratio', 0.62))

        packet_rate = float(features['packet_rate'])
        syn_ratio = float(features['syn_ratio'])
        unique_sources = int(features['unique_sources'])

        if packet_rate < packet_rate_threshold or syn_ratio < syn_ratio_threshold or unique_sources < 15:
            return []

        target = Counter(str(e.get('destination_ip', '')) for e in events).most_common(1)[0][0]
        confidence = _clamp01(
            0.4 * (packet_rate / packet_rate_threshold)
            + 0.35 * (syn_ratio / syn_ratio_threshold)
            + 0.25 * (unique_sources / 25.0)
        )
        return [self._build_detection('ddos_syn_flood', confidence, source_ip=None, target_ip=target, features=features)]

    def _detect_dns_anomaly(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        dns_spike_threshold = int(self.thresholds.get('dns_spike_requests', 60))
        entropy_threshold = float(self.thresholds.get('dns_entropy', 3.2))

        dns_events = [
            e for e in events if int(e.get('destination_port') or 0) == DNS_PORT or str(e.get('service')) == 'dns'
        ]
        if not dns_events:
            return []

        dns_spike = len(dns_events)
        entropy_avg = sum(_as_number(e.get('entropy_score')) for e in dns_events) / max(1, len(dns_events))
        dns_signatures = [e.get('request_signature') for e in dns_events if e.get('request_signature')]
        repeated_dns = sum(count for count in Counter(dns_signatures).values() if count > 1)
        repeat_ratio = repeated_dns / max(1, len(dns_events))

        signal_spike = dns_spike >= dns_spike_threshold
        signal_entropy = entropy_avg >= entropy_threshold
        signal_repeat = repeat_ratio >= 0.3
        if int(signal_spike) + int(signal_entropy) + int(signal_repeat) < 2:
            return []

        source = Counter(str(e.get('source_ip', '')) for e in dns_events).most_common(1)[0][0]
        target = Counter(str(e.get('destination_ip', '')) for e in dns_events).most_common(1)[0][0]
        confidence = _clamp01(
            0.45 * (dns_spike / max(1, dns_spike_threshold))
            + 0.35 * (entropy_avg / max(0.1, entropy_threshold))
            + 0.2 * (repeat_ratio / 0.3)
        )
        return [self._build_detection('dns_anomaly', confidence, source, target, features)]

    def _detect_internal_anomaly(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        internal_bytes_threshold = float(self.thresholds.get('internal_anomaly_bytes', 450000))

        internal_events = [e for e in events if e.get('is_internal_source') and e.get('is_internal_destination')]
        if not internal_events:
            return []

        by_source_bytes: Counter[str] = Counter()
        by_source_destinations: dict[str, set[str]] = defaultdict(set)
        for event in internal_events:
            source = str(event.get('source_ip', ''))
            destination = str(event.get('destination_ip', ''))
            payload = int(event.get('bytes', 0))
            if source:
                by_source_bytes[source] += payload
                if destination:
                    by_source_destinations[source].add(destination)

        if not by_source_bytes:
            return []

        source = by_source_bytes.most_common(1)[0][0]
        source_bytes = float(by_source_bytes[source])
        source_unique_dest = len(by_source_destinations.get(source, set()))
        entropy_avg = sum(_as_number(e.get('entropy_score')) for e in internal_events) / max(1, len(internal_events))
        failed_connections = sum(int(e.get('failed_connections', 0)) for e in internal_events)

        high_volume = source_bytes >= internal_bytes_threshold
        high_entropy = entropy_avg >= 3.6
        broad_spread = source_unique_dest >= 8
        failure_spike = failed_connections >= int(self.thresholds.get('lateral_failed', 10))

        if not high_volume or (int(high_entropy) + int(broad_spread) + int(failure_spike) < 1):
            return []

        target_counter = Counter(str(e.get('destination_ip', '')) for e in internal_events if e.get('source_ip') == source)
        target = target_counter.most_common(1)[0][0] if target_counter else None
        confidence = _clamp01(
            0.5 * (source_bytes / max(1.0, internal_bytes_threshold))
            + 0.3 * (entropy_avg / 3.6)
            + 0.2 * (source_unique_dest / 8.0)
        )
        return [self._build_detection('internal_anomaly', confidence, source, target, features)]

    def _detect_lateral_movement(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        host_threshold = int(self.thresholds.get('lateral_unique_hosts', 8))
        failed_threshold = int(self.thresholds.get('lateral_failed', 10))

        lateral_events = [
            e
            for e in events
            if e.get('is_internal_source')
            and e.get('is_internal_destination')
            and int(e.get('destination_port') or 0) in LATERAL_PORTS
        ]
        if not lateral_events:
            return []

        destinations_by_source: dict[str, set[str]] = defaultdict(set)
        failures_by_source: Counter[str] = Counter()
        for event in lateral_events:
            source = str(event.get('source_ip', ''))
            destination = str(event.get('destination_ip', ''))
            if source and destination:
                destinations_by_source[source].add(destination)
            failures_by_source[source] += int(event.get('failed_connections', 0))

        source = max(destinations_by_source, key=lambda key: len(destinations_by_source[key]))
        unique_hosts = len(destinations_by_source[source])
        failures = failures_by_source[source]

        if unique_hosts < host_threshold and failures < failed_threshold:
            return []

        confidence = _clamp01(0.6 * (unique_hosts / host_threshold) + 0.4 * (failures / max(1, failed_threshold)))
        target = next(iter(destinations_by_source[source])) if destinations_by_source[source] else None
        return [self._build_detection('lateral_movement', confidence, source, target, features)]

    def _detect_exfiltration(self, events: list[dict[str, Any]], features: dict[str, Any]) -> list[Detection]:
        bytes_threshold = float(self.thresholds.get('exfil_bytes', 850000))
        entropy_threshold = float(self.thresholds.get('exfil_entropy', 4.0))

        outbound_events = [e for e in events if e.get('is_internal_source') and not e.get('is_internal_destination')]
        if not outbound_events:
            return []

        outbound_bytes = sum(int(e.get('bytes', 0)) for e in outbound_events)
        entropy_avg = sum(_as_number(e.get('entropy_score')) for e in outbound_events) / max(1, len(outbound_events))
        avg_packet = sum(int(e.get('bytes', 0)) for e in outbound_events) / max(1, sum(int(e.get('packets', 0)) for e in outbound_events))

        if outbound_bytes < bytes_threshold and entropy_avg < entropy_threshold and avg_packet < 900:
            return []

        source = Counter(str(e.get('source_ip', '')) for e in outbound_events).most_common(1)[0][0]
        target = Counter(str(e.get('destination_ip', '')) for e in outbound_events).most_common(1)[0][0]
        confidence = _clamp01(
            0.45 * (outbound_bytes / max(1.0, bytes_threshold))
            + 0.35 * (entropy_avg / max(0.1, entropy_threshold))
            + 0.2 * (avg_packet / 900.0)
        )
        return [self._build_detection('exfiltration', confidence, source, target, features)]

    def _build_detection(
        self,
        detection_type: str,
        confidence: float,
        source_ip: str | None,
        target_ip: str | None,
        features: dict[str, Any],
    ) -> Detection:
        severity = 'info'
        if confidence >= 0.75:
            severity = 'critical'
        elif confidence >= 0.45:
            severity = 'warning'

        return Detection(
            detection_type=detection_type,
            confidence=round(_clamp01(confidence), 4),
            severity=severity,
            source_ip=source_ip,
            target_ip=target_ip,
            window_start=features['window_start'],
            window_end=features['window_end'],
            features=self._serializable_features(features),
            related_defenses=list(DEFAULT_DEFENSE_MAP.get(detection_type, [])),
            risk_contribution=round(_clamp01(confidence) * RISK_MULTIPLIER.get(detection_type, 1.0), 4),
        )

    @staticmethod
    def _serializable_features(features: dict[str, Any]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in features.items():
            if isinstance(value, datetime):
                output[key] = value.isoformat()
            else:
                output[key] = value
        return output

    @staticmethod
    def _parse_datetime(value: Any) -> datetime:
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if isinstance(value, str):
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc)
