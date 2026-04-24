from __future__ import annotations

from datetime import datetime, timedelta, timezone
from random import Random
from typing import Any


INTERNAL_NET = [f'10.10.{i}.{j}' for i in range(1, 6) for j in range(10, 70, 10)]
TARGET_NET = [f'10.20.{i}.{j}' for i in range(1, 5) for j in range(5, 90, 15)]
EXTERNAL_NET = [f'185.22.{i}.{j}' for i in range(10, 20) for j in range(2, 8)]

SERVICES = [
    ('portal', 443),
    ('lms', 443),
    ('auth', 389),
    ('files', 445),
    ('dns', 53),
    ('api', 8443),
]


class TrafficSimulator:
    def __init__(self, seed: int = 42) -> None:
        self.random = Random(seed)

    def generate(self, scenario: str, count: int = 300) -> list[dict[str, Any]]:
        scenario = scenario.lower().strip()
        start = datetime.now(timezone.utc) - timedelta(seconds=90)

        if scenario == 'normal':
            return self._normal(start, count)
        if scenario in {'port_scan', 'port-scan'}:
            return self._port_scan(start, count)
        if scenario in {'brute_force', 'bruteforce'}:
            return self._brute_force(start, count)
        if scenario in {'ddos', 'ddos_syn_flood'}:
            return self._ddos(start, count)
        if scenario in {'mixed', 'combo'}:
            return self._mixed(start, count)

        raise ValueError(f'Unsupported scenario: {scenario}')

    def _normal(self, start: datetime, count: int) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        for i in range(count):
            ts = start + timedelta(milliseconds=300 * i)
            service, dst_port = self.random.choice(SERVICES)
            source = self.random.choice(INTERNAL_NET)
            target = self.random.choice(TARGET_NET)
            packets = self.random.randint(3, 30)
            bytes_count = packets * self.random.randint(120, 680)

            events.append(
                {
                    'timestamp': ts,
                    'source_ip': source,
                    'destination_ip': target,
                    'source_port': self.random.randint(1024, 65535),
                    'destination_port': dst_port,
                    'protocol': 'TCP',
                    'service': service,
                    'packets': packets,
                    'bytes': bytes_count,
                    'duration_sec': round(self.random.uniform(0.02, 1.2), 3),
                    'syn_count': 1,
                    'ack_count': 1,
                    'rst_count': 0,
                    'failed_connections': 1 if self.random.random() < 0.01 else 0,
                    # Near-unique signatures emulate healthy diversified requests.
                    'request_signature': f'{service}-ok-{i}-{self.random.randint(1000, 9999)}',
                    'entropy_score': round(self.random.uniform(1.0, 2.1), 3),
                    'is_internal_source': True,
                    'is_internal_destination': True,
                    'scenario': 'normal',
                    'raw': {'simulator': 'normal'},
                }
            )

        return events

    def _port_scan(self, start: datetime, count: int) -> list[dict[str, Any]]:
        events = self._normal(start, max(120, count // 2))
        attacker = self.random.choice(EXTERNAL_NET)
        target = self.random.choice(TARGET_NET)

        for i in range(max(90, count // 2)):
            ts = start + timedelta(milliseconds=120 * i)
            events.append(
                {
                    'timestamp': ts,
                    'source_ip': attacker,
                    'destination_ip': target,
                    'source_port': self.random.randint(25000, 60000),
                    'destination_port': 1 + (i % 120),
                    'protocol': 'TCP',
                    'service': 'scan',
                    'packets': self.random.randint(1, 3),
                    'bytes': self.random.randint(60, 220),
                    'duration_sec': round(self.random.uniform(0.01, 0.08), 3),
                    'syn_count': 1,
                    'ack_count': 0,
                    'rst_count': 0,
                    'failed_connections': 1,
                    'request_signature': f'scan-{i % 12}',
                    'entropy_score': round(self.random.uniform(2.8, 3.7), 3),
                    'is_internal_source': False,
                    'is_internal_destination': True,
                    'scenario': 'port_scan',
                    'raw': {'simulator': 'port_scan'},
                }
            )

        return events

    def _brute_force(self, start: datetime, count: int) -> list[dict[str, Any]]:
        events = self._normal(start, max(160, count // 2))
        source_pool = self.random.sample(EXTERNAL_NET, k=5)
        target = self.random.choice([ip for ip in TARGET_NET if ip.endswith('.5') or ip.endswith('.20')])

        for i in range(max(120, count // 2)):
            ts = start + timedelta(milliseconds=150 * i)
            src = source_pool[i % len(source_pool)]
            events.append(
                {
                    'timestamp': ts,
                    'source_ip': src,
                    'destination_ip': target,
                    'source_port': self.random.randint(40000, 65000),
                    'destination_port': 389,
                    'protocol': 'TCP',
                    'service': 'auth',
                    'packets': self.random.randint(2, 5),
                    'bytes': self.random.randint(220, 900),
                    'duration_sec': round(self.random.uniform(0.01, 0.2), 3),
                    'syn_count': 1,
                    'ack_count': 0,
                    'rst_count': 1 if self.random.random() < 0.4 else 0,
                    'failed_connections': 1,
                    'request_signature': f'login-user-{i % 8}',
                    'entropy_score': round(self.random.uniform(2.2, 3.9), 3),
                    'is_internal_source': False,
                    'is_internal_destination': True,
                    'scenario': 'brute_force',
                    'raw': {'simulator': 'brute_force'},
                }
            )

        return events

    def _ddos(self, start: datetime, count: int) -> list[dict[str, Any]]:
        events = self._normal(start, max(90, count // 4))
        target = self.random.choice(TARGET_NET)
        attackers = self.random.sample(EXTERNAL_NET, k=40)

        for i in range(max(240, count)):
            ts = start + timedelta(milliseconds=35 * i)
            source = attackers[i % len(attackers)]
            packets = self.random.randint(30, 95)
            events.append(
                {
                    'timestamp': ts,
                    'source_ip': source,
                    'destination_ip': target,
                    'source_port': self.random.randint(20000, 65000),
                    'destination_port': 443,
                    'protocol': 'TCP',
                    'service': 'http',
                    'packets': packets,
                    'bytes': packets * self.random.randint(45, 120),
                    'duration_sec': round(self.random.uniform(0.005, 0.08), 3),
                    'syn_count': packets,
                    'ack_count': self.random.randint(0, 3),
                    'rst_count': 0,
                    'failed_connections': 1 if self.random.random() < 0.7 else 0,
                    'request_signature': f'syn-{i % 3}',
                    'entropy_score': round(self.random.uniform(3.0, 4.3), 3),
                    'is_internal_source': False,
                    'is_internal_destination': True,
                    'scenario': 'ddos',
                    'raw': {'simulator': 'ddos'},
                }
            )

        return events

    def _mixed(self, start: datetime, count: int) -> list[dict[str, Any]]:
        normal = self._normal(start, max(110, count // 3))
        scan = self._port_scan(start + timedelta(seconds=8), max(120, count // 3))
        brute = self._brute_force(start + timedelta(seconds=18), max(130, count // 3))
        ddos = self._ddos(start + timedelta(seconds=28), max(180, count // 3))

        # Exfiltration flavored tail from internal host to external endpoint.
        exfil: list[dict[str, Any]] = []
        source = self.random.choice(INTERNAL_NET)
        target = self.random.choice(EXTERNAL_NET)
        for i in range(70):
            ts = start + timedelta(seconds=45) + timedelta(milliseconds=210 * i)
            packets = self.random.randint(20, 40)
            exfil.append(
                {
                    'timestamp': ts,
                    'source_ip': source,
                    'destination_ip': target,
                    'source_port': self.random.randint(12000, 18000),
                    'destination_port': 443,
                    'protocol': 'TCP',
                    'service': 'https',
                    'packets': packets,
                    'bytes': packets * self.random.randint(900, 1700),
                    'duration_sec': round(self.random.uniform(0.3, 1.8), 3),
                    'syn_count': 1,
                    'ack_count': 2,
                    'rst_count': 0,
                    'failed_connections': 0,
                    'request_signature': f'exfil-chunk-{i % 5}',
                    'entropy_score': round(self.random.uniform(4.1, 6.0), 3),
                    'is_internal_source': True,
                    'is_internal_destination': False,
                    'scenario': 'mixed',
                    'raw': {'simulator': 'mixed-exfil'},
                }
            )

        return sorted(normal + scan + brute + ddos + exfil, key=lambda e: e['timestamp'])
