from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.schemas.event import TrafficEventIn

try:
    from scapy.all import IP, TCP, UDP, rdpcap  # type: ignore
except Exception:  # pragma: no cover - optional dependency at runtime
    rdpcap = None
    IP = None
    TCP = None
    UDP = None


def _parse_ts(value: str | datetime | None) -> datetime:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in {'1', 'true', 'yes', 'y'}
    return False


def parse_json_events(payload: list[dict[str, Any]]) -> list[TrafficEventIn]:
    return [TrafficEventIn(**item) for item in payload]


def parse_csv_events(content: str) -> list[TrafficEventIn]:
    reader = csv.DictReader(io.StringIO(content.strip()))
    events: list[TrafficEventIn] = []
    for row in reader:
        events.append(
            TrafficEventIn(
                timestamp=_parse_ts(row.get('timestamp')),
                source_ip=str(row.get('source_ip', '0.0.0.0')),
                destination_ip=str(row.get('destination_ip', '0.0.0.0')),
                source_port=int(row['source_port']) if row.get('source_port') else None,
                destination_port=int(row['destination_port']) if row.get('destination_port') else None,
                protocol=str(row.get('protocol', 'TCP')),
                service=row.get('service') or None,
                packets=int(row.get('packets', 1)),
                bytes=int(row.get('bytes', 0)),
                duration_sec=float(row.get('duration_sec', 0.0)),
                syn_count=int(row.get('syn_count', 0)),
                ack_count=int(row.get('ack_count', 0)),
                rst_count=int(row.get('rst_count', 0)),
                failed_connections=int(row.get('failed_connections', 0)),
                request_signature=row.get('request_signature') or None,
                entropy_score=float(row.get('entropy_score', 0.0)),
                is_internal_source=_coerce_bool(row.get('is_internal_source')),
                is_internal_destination=_coerce_bool(row.get('is_internal_destination')),
                scenario=row.get('scenario') or None,
                raw={},
            )
        )
    return events


def parse_pcap_events(path: str) -> list[TrafficEventIn]:
    if rdpcap is None or IP is None:
        raise RuntimeError('scapy is required for PCAP parsing but is not available')

    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f'PCAP file not found: {path}')

    packets = rdpcap(str(file_path))
    events: list[TrafficEventIn] = []

    for packet in packets:
        if IP not in packet:
            continue
        ip_layer = packet[IP]

        protocol = 'IP'
        source_port = None
        destination_port = None
        syn_count = 0
        ack_count = 0
        rst_count = 0

        if TCP is not None and TCP in packet:
            protocol = 'TCP'
            tcp = packet[TCP]
            source_port = int(tcp.sport)
            destination_port = int(tcp.dport)
            flags = int(tcp.flags)
            syn_count = 1 if flags & 0x02 else 0
            ack_count = 1 if flags & 0x10 else 0
            rst_count = 1 if flags & 0x04 else 0
        elif UDP is not None and UDP in packet:
            protocol = 'UDP'
            udp = packet[UDP]
            source_port = int(udp.sport)
            destination_port = int(udp.dport)

        events.append(
            TrafficEventIn(
                timestamp=datetime.now(timezone.utc),
                source_ip=str(ip_layer.src),
                destination_ip=str(ip_layer.dst),
                source_port=source_port,
                destination_port=destination_port,
                protocol=protocol,
                packets=1,
                bytes=int(len(packet)),
                duration_sec=0.0,
                syn_count=syn_count,
                ack_count=ack_count,
                rst_count=rst_count,
                failed_connections=1 if rst_count else 0,
                request_signature=f'{protocol}-{destination_port}',
                entropy_score=0.0,
                is_internal_source=str(ip_layer.src).startswith('10.'),
                is_internal_destination=str(ip_layer.dst).startswith('10.'),
                raw={'import': 'pcap'},
            )
        )

    return events
