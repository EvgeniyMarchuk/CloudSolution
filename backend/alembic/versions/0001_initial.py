"""Initial schema

Revision ID: 0001_initial
Revises: 
Create Date: 2026-04-14 20:00:00

"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = '0001_initial'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'assets',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('asset_type', sa.String(length=64), nullable=False),
        sa.Column('criticality', sa.Float(), nullable=False),
        sa.Column('damage_value', sa.Float(), nullable=False),
        sa.Column('acceptable_risk', sa.Float(), nullable=False),
        sa.Column('metadata_json', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint('name'),
    )
    op.create_index('ix_assets_name', 'assets', ['name'])

    op.create_table(
        'config_entries',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('key', sa.String(length=128), nullable=False),
        sa.Column('value', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint('key'),
    )
    op.create_index('ix_config_entries_key', 'config_entries', ['key'])

    op.create_table(
        'defense_functions',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('code', sa.String(length=64), nullable=False),
        sa.Column('name', sa.String(length=128), nullable=False),
        sa.Column('description', sa.String(length=512), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default=sa.text('true')),
        sa.Column('weight', sa.Float(), nullable=False),
        sa.Column('prior_strength', sa.Float(), nullable=False),
        sa.Column('event_mapping', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint('code'),
    )
    op.create_index('ix_defense_functions_code', 'defense_functions', ['code'])
    op.create_index('ix_defense_functions_enabled', 'defense_functions', ['enabled'])

    op.create_table(
        'defense_levels',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('defense_id', sa.Integer(), sa.ForeignKey('defense_functions.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(length=64), nullable=False),
        sa.Column('weight', sa.Float(), nullable=False),
        sa.Column('success_probability', sa.Float(), nullable=False),
        sa.Column('damage_modifier', sa.Float(), nullable=False),
        sa.Column('is_enabled', sa.Boolean(), nullable=False, server_default=sa.text('true')),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint('defense_id', 'name', name='uq_defense_levels_name'),
    )
    op.create_index('ix_defense_levels_defense_id', 'defense_levels', ['defense_id'])
    op.create_index('ix_defense_levels_defense_enabled', 'defense_levels', ['defense_id', 'is_enabled'])

    op.create_table(
        'defense_calibrations',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('defense_id', sa.Integer(), sa.ForeignKey('defense_functions.id', ondelete='CASCADE'), nullable=False),
        sa.Column('alpha', sa.Float(), nullable=False),
        sa.Column('beta', sa.Float(), nullable=False),
        sa.Column('observed_successes', sa.Float(), nullable=False),
        sa.Column('observed_failures', sa.Float(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint('defense_id'),
    )
    op.create_index('ix_defense_calibrations_defense_id', 'defense_calibrations', ['defense_id'])

    op.create_table(
        'network_events',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source_ip', sa.String(length=64), nullable=False),
        sa.Column('destination_ip', sa.String(length=64), nullable=False),
        sa.Column('source_port', sa.Integer(), nullable=True),
        sa.Column('destination_port', sa.Integer(), nullable=True),
        sa.Column('protocol', sa.String(length=16), nullable=False),
        sa.Column('service', sa.String(length=64), nullable=True),
        sa.Column('packets', sa.Integer(), nullable=False),
        sa.Column('bytes', sa.Integer(), nullable=False),
        sa.Column('duration_sec', sa.Float(), nullable=False),
        sa.Column('syn_count', sa.Integer(), nullable=False),
        sa.Column('ack_count', sa.Integer(), nullable=False),
        sa.Column('rst_count', sa.Integer(), nullable=False),
        sa.Column('failed_connections', sa.Integer(), nullable=False),
        sa.Column('request_signature', sa.String(length=128), nullable=True),
        sa.Column('entropy_score', sa.Float(), nullable=False),
        sa.Column('is_internal_source', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('is_internal_destination', sa.Boolean(), nullable=False, server_default=sa.text('false')),
        sa.Column('scenario', sa.String(length=64), nullable=True),
        sa.Column('raw', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_network_events_timestamp', 'network_events', ['timestamp'])
    op.create_index('ix_network_events_source_ip', 'network_events', ['source_ip'])
    op.create_index('ix_network_events_destination_ip', 'network_events', ['destination_ip'])
    op.create_index('ix_network_events_scenario', 'network_events', ['scenario'])
    op.create_index('ix_network_events_time_src_dst', 'network_events', ['timestamp', 'source_ip', 'destination_ip'])

    op.create_table(
        'incidents',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('detection_type', sa.String(length=64), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('severity', sa.String(length=16), nullable=False),
        sa.Column('source_ip', sa.String(length=64), nullable=True),
        sa.Column('target_ip', sa.String(length=64), nullable=True),
        sa.Column('window_start', sa.DateTime(timezone=True), nullable=False),
        sa.Column('window_end', sa.DateTime(timezone=True), nullable=False),
        sa.Column('features', sa.JSON(), nullable=False),
        sa.Column('related_defenses', sa.JSON(), nullable=False),
        sa.Column('risk_contribution', sa.Float(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_incidents_detection_type', 'incidents', ['detection_type'])
    op.create_index('ix_incidents_severity', 'incidents', ['severity'])
    op.create_index('ix_incidents_source_ip', 'incidents', ['source_ip'])
    op.create_index('ix_incidents_target_ip', 'incidents', ['target_ip'])
    op.create_index('ix_incidents_status', 'incidents', ['status'])
    op.create_index('ix_incidents_window_end', 'incidents', ['window_end'])
    op.create_index('ix_incidents_time_type', 'incidents', ['window_end', 'detection_type'])

    op.create_table(
        'risk_snapshots',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('protection_probability', sa.Float(), nullable=False),
        sa.Column('attack_probability', sa.Float(), nullable=False),
        sa.Column('expected_damage', sa.Float(), nullable=False),
        sa.Column('risk_value', sa.Float(), nullable=False),
        sa.Column('acceptable_attack_probability', sa.Float(), nullable=False),
        sa.Column('reserve_margin', sa.Float(), nullable=False),
        sa.Column('status_color', sa.String(length=16), nullable=False),
        sa.Column('defense_breakdown', sa.JSON(), nullable=False),
        sa.Column('triggered_incident_ids', sa.JSON(), nullable=False),
        sa.Column('notes', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_risk_snapshots_status_color', 'risk_snapshots', ['status_color'])
    op.create_index('ix_risk_snapshots_created_status', 'risk_snapshots', ['created_at', 'status_color'])

    op.create_table(
        'alerts',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('level', sa.String(length=16), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('incident_id', sa.Integer(), sa.ForeignKey('incidents.id', ondelete='SET NULL'), nullable=True),
        sa.Column('risk_snapshot_id', sa.Integer(), sa.ForeignKey('risk_snapshots.id', ondelete='SET NULL'), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.text('true')),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index('ix_alerts_level', 'alerts', ['level'])
    op.create_index('ix_alerts_is_active', 'alerts', ['is_active'])
    op.create_index('ix_alerts_created_level', 'alerts', ['created_at', 'level'])


def downgrade() -> None:
    op.drop_index('ix_alerts_created_level', table_name='alerts')
    op.drop_index('ix_alerts_is_active', table_name='alerts')
    op.drop_index('ix_alerts_level', table_name='alerts')
    op.drop_table('alerts')

    op.drop_index('ix_risk_snapshots_created_status', table_name='risk_snapshots')
    op.drop_index('ix_risk_snapshots_status_color', table_name='risk_snapshots')
    op.drop_table('risk_snapshots')

    op.drop_index('ix_incidents_time_type', table_name='incidents')
    op.drop_index('ix_incidents_window_end', table_name='incidents')
    op.drop_index('ix_incidents_status', table_name='incidents')
    op.drop_index('ix_incidents_target_ip', table_name='incidents')
    op.drop_index('ix_incidents_source_ip', table_name='incidents')
    op.drop_index('ix_incidents_severity', table_name='incidents')
    op.drop_index('ix_incidents_detection_type', table_name='incidents')
    op.drop_table('incidents')

    op.drop_index('ix_network_events_time_src_dst', table_name='network_events')
    op.drop_index('ix_network_events_scenario', table_name='network_events')
    op.drop_index('ix_network_events_destination_ip', table_name='network_events')
    op.drop_index('ix_network_events_source_ip', table_name='network_events')
    op.drop_index('ix_network_events_timestamp', table_name='network_events')
    op.drop_table('network_events')

    op.drop_index('ix_defense_calibrations_defense_id', table_name='defense_calibrations')
    op.drop_table('defense_calibrations')

    op.drop_index('ix_defense_levels_defense_enabled', table_name='defense_levels')
    op.drop_index('ix_defense_levels_defense_id', table_name='defense_levels')
    op.drop_table('defense_levels')

    op.drop_index('ix_defense_functions_enabled', table_name='defense_functions')
    op.drop_index('ix_defense_functions_code', table_name='defense_functions')
    op.drop_table('defense_functions')

    op.drop_index('ix_config_entries_key', table_name='config_entries')
    op.drop_table('config_entries')

    op.drop_index('ix_assets_name', table_name='assets')
    op.drop_table('assets')
