from __future__ import annotations

from copy import deepcopy

DEFAULT_GLOBAL_CONFIG: dict[str, object] = {
    'window_seconds': 60,
    'acceptable_attack_probability': 0.18,
    'alert_thresholds': {
        'warning_risk_ratio': 0.75,
        'critical_risk_ratio': 1.0,
    },
    'bayesian': {
        'decay_factor': 0.97,
        'benign_weight': 0.006,
        'impacted_success_discount': 0.3,
        'failure_weight': 1.4,
    },
    'detector_thresholds': {
        'port_scan_ports': 18,
        'port_scan_failed_connections': 8,
        'bruteforce_failures': 20,
        'bruteforce_attempts': 30,
        'ddos_packet_rate': 450,
        'ddos_syn_ratio': 0.62,
        'dns_spike_requests': 60,
        'dns_entropy': 3.2,
        'lateral_unique_hosts': 8,
        'lateral_failed': 10,
        'exfil_bytes': 850000,
        'exfil_entropy': 4.0,
        'internal_anomaly_bytes': 450000,
    },
    'internal_cidrs': ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
}

DEFAULT_RISK_MODEL: dict[str, object] = {
    'logical_structure': {
        'type': 'AND',
        'children': [
            {'type': 'OR', 'children': [{'defense': 'fw'}, {'defense': 'ids_ips'}]},
            {'type': 'OR', 'children': [{'defense': 'auth_hardening'}, {'defense': 'rate_limit'}]},
            {'type': 'OR', 'children': [{'defense': 'dns_protection'}, {'defense': 'anomaly_monitor'}]},
            {'type': 'OR', 'children': [{'defense': 'segmentation'}, {'defense': 'endpoint_edr'}]},
            {'type': 'OR', 'children': [{'defense': 'dlp'}, {'defense': 'backup_ir'}]},
        ],
    },
    'notes': 'Monotonic barrier model: object remains protected when each barrier group has at least one effective defense.',
}

DEFAULT_DEFENSES: list[dict[str, object]] = [
    {
        'code': 'fw',
        'name': 'Network Firewall',
        'description': 'L3/L4 filtering and ACL controls',
        'weight': 1.0,
        'event_mapping': ['port_scan', 'ddos_syn_flood', 'lateral_movement'],
        'prior_strength': 10.0,
        'levels': [
            {'name': 'baseline', 'weight': 0.45, 'success_probability': 0.72},
            {'name': 'hardened', 'weight': 0.35, 'success_probability': 0.86},
            {'name': 'adaptive', 'weight': 0.20, 'success_probability': 0.93},
        ],
    },
    {
        'code': 'ids_ips',
        'name': 'IDS / IPS',
        'description': 'Signature + behavior based intrusion prevention',
        'weight': 1.0,
        'event_mapping': ['port_scan', 'ddos_syn_flood', 'internal_anomaly'],
        'prior_strength': 10.0,
        'levels': [
            {'name': 'signature_only', 'weight': 0.40, 'success_probability': 0.64},
            {'name': 'hybrid', 'weight': 0.35, 'success_probability': 0.79},
            {'name': 'managed_soc', 'weight': 0.25, 'success_probability': 0.9},
        ],
    },
    {
        'code': 'auth_hardening',
        'name': 'Authentication Hardening',
        'description': 'MFA, lockout, adaptive authentication',
        'weight': 1.0,
        'event_mapping': ['brute_force', 'lateral_movement'],
        'prior_strength': 12.0,
        'levels': [
            {'name': 'password_policy', 'weight': 0.35, 'success_probability': 0.58},
            {'name': 'mfa_lockout', 'weight': 0.45, 'success_probability': 0.84},
            {'name': 'adaptive_mfa', 'weight': 0.20, 'success_probability': 0.92},
        ],
    },
    {
        'code': 'rate_limit',
        'name': 'Rate Limiting / WAF',
        'description': 'Request throttling and API abuse protection',
        'weight': 1.0,
        'event_mapping': ['brute_force', 'ddos_syn_flood'],
        'prior_strength': 10.0,
        'levels': [
            {'name': 'static_limits', 'weight': 0.5, 'success_probability': 0.66},
            {'name': 'adaptive_limits', 'weight': 0.3, 'success_probability': 0.82},
            {'name': 'waf_managed', 'weight': 0.2, 'success_probability': 0.9},
        ],
    },
    {
        'code': 'dns_protection',
        'name': 'DNS Security',
        'description': 'DNS filtering, sinkhole, anomaly intelligence',
        'weight': 1.0,
        'event_mapping': ['dns_anomaly', 'exfiltration'],
        'prior_strength': 8.0,
        'levels': [
            {'name': 'blacklist', 'weight': 0.45, 'success_probability': 0.61},
            {'name': 'threat_intel', 'weight': 0.35, 'success_probability': 0.79},
            {'name': 'adaptive_sinkhole', 'weight': 0.2, 'success_probability': 0.89},
        ],
    },
    {
        'code': 'endpoint_edr',
        'name': 'Endpoint EDR',
        'description': 'Endpoint telemetry and response',
        'weight': 1.0,
        'event_mapping': ['internal_anomaly', 'lateral_movement'],
        'prior_strength': 10.0,
        'levels': [
            {'name': 'av_only', 'weight': 0.30, 'success_probability': 0.52},
            {'name': 'edr_baseline', 'weight': 0.45, 'success_probability': 0.76},
            {'name': 'edr_xdr', 'weight': 0.25, 'success_probability': 0.91},
        ],
    },
    {
        'code': 'segmentation',
        'name': 'Network Segmentation',
        'description': 'Micro-segmentation and east-west controls',
        'weight': 1.0,
        'event_mapping': ['lateral_movement', 'internal_anomaly'],
        'prior_strength': 11.0,
        'levels': [
            {'name': 'vlan_basic', 'weight': 0.4, 'success_probability': 0.67},
            {'name': 'zone_policies', 'weight': 0.35, 'success_probability': 0.82},
            {'name': 'microsegment', 'weight': 0.25, 'success_probability': 0.92},
        ],
    },
    {
        'code': 'anomaly_monitor',
        'name': 'Behavioral Monitoring',
        'description': 'Statistical monitoring and threat hunting',
        'weight': 1.0,
        'event_mapping': ['dns_anomaly', 'internal_anomaly', 'exfiltration'],
        'prior_strength': 9.0,
        'levels': [
            {'name': 'basic_stats', 'weight': 0.4, 'success_probability': 0.55},
            {'name': 'ueba', 'weight': 0.4, 'success_probability': 0.78},
            {'name': 'active_hunt', 'weight': 0.2, 'success_probability': 0.9},
        ],
    },
    {
        'code': 'dlp',
        'name': 'Data Loss Prevention',
        'description': 'Outbound data controls and content filtering',
        'weight': 1.0,
        'event_mapping': ['exfiltration', 'dns_anomaly'],
        'prior_strength': 10.0,
        'levels': [
            {'name': 'keyword_rules', 'weight': 0.45, 'success_probability': 0.59},
            {'name': 'classification', 'weight': 0.35, 'success_probability': 0.8},
            {'name': 'inline_dlp', 'weight': 0.2, 'success_probability': 0.9},
        ],
    },
    {
        'code': 'backup_ir',
        'name': 'Backup & Incident Response',
        'description': 'Containment and recovery capability',
        'weight': 1.0,
        'event_mapping': ['ddos_syn_flood', 'exfiltration', 'internal_anomaly'],
        'prior_strength': 8.0,
        'levels': [
            {'name': 'manual_playbooks', 'weight': 0.35, 'success_probability': 0.63},
            {'name': 'automated_ir', 'weight': 0.45, 'success_probability': 0.81},
            {'name': 'chaos_tested_ir', 'weight': 0.2, 'success_probability': 0.91},
        ],
    },
]

DEFAULT_ASSETS: list[dict[str, object]] = [
    {
        'name': 'University Web Portal',
        'asset_type': 'web',
        'criticality': 0.95,
        'damage_value': 160000.0,
        'acceptable_risk': 0.22,
        'metadata_json': {'service': 'portal', 'owner': 'it-ops'},
    },
    {
        'name': 'LMS Platform',
        'asset_type': 'lms',
        'criticality': 0.9,
        'damage_value': 180000.0,
        'acceptable_risk': 0.2,
        'metadata_json': {'service': 'lms', 'owner': 'education-tech'},
    },
    {
        'name': 'Identity Provider',
        'asset_type': 'auth',
        'criticality': 1.0,
        'damage_value': 250000.0,
        'acceptable_risk': 0.16,
        'metadata_json': {'service': 'auth', 'owner': 'secops'},
    },
    {
        'name': 'File Storage Cluster',
        'asset_type': 'storage',
        'criticality': 0.88,
        'damage_value': 220000.0,
        'acceptable_risk': 0.2,
        'metadata_json': {'service': 'files', 'owner': 'infra'},
    },
    {
        'name': 'Campus DNS',
        'asset_type': 'dns',
        'criticality': 0.8,
        'damage_value': 120000.0,
        'acceptable_risk': 0.24,
        'metadata_json': {'service': 'dns', 'owner': 'netops'},
    },
    {
        'name': 'Internal API Gateway',
        'asset_type': 'api',
        'criticality': 0.84,
        'damage_value': 140000.0,
        'acceptable_risk': 0.22,
        'metadata_json': {'service': 'api', 'owner': 'platform'},
    },
    {
        'name': 'Network Core',
        'asset_type': 'network',
        'criticality': 0.98,
        'damage_value': 260000.0,
        'acceptable_risk': 0.15,
        'metadata_json': {'service': 'core', 'owner': 'netsec'},
    },
]


def clone_default_global_config() -> dict[str, object]:
    return deepcopy(DEFAULT_GLOBAL_CONFIG)


def clone_default_risk_model() -> dict[str, object]:
    return deepcopy(DEFAULT_RISK_MODEL)
