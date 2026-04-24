from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime
from typing import Any

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

API_BASE_URL = os.getenv('API_BASE_URL', 'http://localhost:8000')

st.set_page_config(page_title='University Cluster Risk Monitor', layout='wide')
st.title('University Cluster Risk Monitor')
st.caption('Логико-вероятностный прототип мониторинга сетевого риска')

if 'refresh_token' not in st.session_state:
    st.session_state['refresh_token'] = 0


def bump_refresh_token() -> None:
    st.session_state['refresh_token'] += 1


@st.cache_data(ttl=5)
def api_get(path: str, refresh_token: int) -> Any:
    response = requests.get(f'{API_BASE_URL}{path}', timeout=20)
    response.raise_for_status()
    return response.json()


def api_post(path: str, payload: dict[str, Any] | None = None) -> Any:
    response = requests.post(f'{API_BASE_URL}{path}', json=payload, timeout=60)
    response.raise_for_status()
    return response.json()


def api_put(path: str, payload: dict[str, Any]) -> Any:
    response = requests.put(f'{API_BASE_URL}{path}', json=payload, timeout=30)
    response.raise_for_status()
    return response.json()


def run_simulation(scenario: str) -> None:
    try:
        result = api_post(f'/simulate/{scenario}')
        st.sidebar.success(
            f"Сценарий '{scenario}' выполнен: событий={result['ingested_events']}, инцидентов={result['generated_incidents']}"
        )
        bump_refresh_token()
        st.rerun()
    except Exception as exc:  # pragma: no cover - UI execution path
        st.sidebar.error(f'Ошибка симуляции: {exc}')


with st.sidebar:
    st.subheader('Управление')
    st.write(f'API: `{API_BASE_URL}`')

    if st.button('Обновить данные', use_container_width=True):
        # Fresh risk snapshot + cache-busting token to force all panels to pull newest data.
        try:
            api_post('/recalculate')
        except Exception:
            pass
        bump_refresh_token()
        st.rerun()

    if st.button('Пересчитать риск', use_container_width=True):
        try:
            api_post('/recalculate')
            bump_refresh_token()
            st.rerun()
            st.success('Пересчёт выполнен')
        except Exception as exc:  # pragma: no cover - UI execution path
            st.error(f'Ошибка: {exc}')

    st.markdown('### Демонстрационные сценарии')
    scenarios = [
        ('Нормальная нагрузка', 'normal'),
        ('Порт-сканирование', 'port_scan'),
        ('Brute force', 'brute_force'),
        ('DDoS-всплеск', 'ddos'),
        ('Смешанный сценарий', 'mixed'),
    ]
    for label, code in scenarios:
        if st.button(label, key=f'scenario_{code}', use_container_width=True):
            run_simulation(code)


try:
    refresh_token = st.session_state['refresh_token']
    current_risk = api_get('/risk/current', refresh_token)['snapshot']
    risk_history = api_get('/risk/history?limit=120', refresh_token)['items']
    events_payload = api_get('/events?limit=300&include_incidents=true', refresh_token)
    alerts = api_get('/alerts?limit=200', refresh_token)['items']
    assets = api_get('/assets', refresh_token)
    defenses = api_get('/defenses', refresh_token)['items']
    config_payload = api_get('/config', refresh_token)
except Exception as exc:  # pragma: no cover - UI execution path
    st.error(f'Не удалось загрузить данные из API: {exc}')
    st.stop()

network_events = events_payload['network_events']
incidents = events_payload['incidents']
asset_breakdown = current_risk.get('notes', {}).get('asset_breakdown', [])

if not asset_breakdown and assets:
    current_attack_probability = float(current_risk.get('attack_probability', 0.0))
    fallback: list[dict[str, Any]] = []
    for asset in assets:
        weighted_damage = float(asset['damage_value']) * float(asset['criticality'])
        acceptable_risk = max(0.0, min(1.0, float(asset['acceptable_risk'])))
        risk_ratio = current_attack_probability / max(1e-6, acceptable_risk)
        status_color = 'green'
        if risk_ratio >= 1.0:
            status_color = 'red'
        elif risk_ratio >= 0.75:
            status_color = 'yellow'

        fallback.append(
            {
                'asset_id': int(asset['id']),
                'asset_name': str(asset['name']),
                'asset_type': str(asset['asset_type']),
                'criticality': float(asset['criticality']),
                'damage_value': float(asset['damage_value']),
                'weighted_damage': weighted_damage,
                'acceptable_risk': acceptable_risk,
                'attack_probability': current_attack_probability,
                'asset_risk': current_attack_probability * weighted_damage,
                'risk_ratio': risk_ratio,
                'status_color': status_color,
            }
        )

    asset_breakdown = sorted(fallback, key=lambda item: float(item['asset_risk']), reverse=True)

asset_breakdown_by_id = {int(item['asset_id']): item for item in asset_breakdown if item.get('asset_id') is not None}

risk_color = current_risk['status_color']

col1, col2, col3, col4 = st.columns(4)
col1.metric('Текущий риск', f"{current_risk['risk_value']:.2f}")
col2.metric('P(успешной атаки)', f"{current_risk['attack_probability']:.3f}")
col3.metric('P(успешной защиты)', f"{current_risk['protection_probability']:.3f}")
col4.metric('Запас устойчивости', f"{current_risk['reserve_margin']:.3f}", delta=risk_color)


tab_dashboard, tab_incidents, tab_defenses, tab_config = st.tabs(
    ['Дашборд', 'Инциденты и алерты', 'Функции защиты', 'Конфигурация']
)

with tab_dashboard:
    st.subheader('Риск во времени')
    if risk_history:
        risk_df = pd.DataFrame(risk_history)
        risk_df['created_at'] = pd.to_datetime(risk_df['created_at'])
        risk_df = risk_df.sort_values('created_at')

        fig = px.line(
            risk_df,
            x='created_at',
            y=['risk_value', 'attack_probability', 'protection_probability'],
            markers=True,
            labels={'value': 'Значение', 'created_at': 'Время'},
            title='Динамика риска и вероятностей',
        )
        st.plotly_chart(fig, use_container_width=True)

    left, right = st.columns([1.3, 1.0])

    with left:
        st.subheader('Подозрительные события по типам')
        if incidents:
            counter = Counter(item['detection_type'] for item in incidents)
            chart_df = pd.DataFrame({'type': list(counter.keys()), 'count': list(counter.values())})
            fig_inc = px.bar(chart_df, x='type', y='count', color='count', title='Инциденты по типам')
            st.plotly_chart(fig_inc, use_container_width=True)
        else:
            st.info('Инцидентов пока нет')

    with right:
        st.subheader('Последние сетевые события')
        if network_events:
            events_df = pd.DataFrame(network_events)[
                [
                    'timestamp',
                    'source_ip',
                    'destination_ip',
                    'destination_port',
                    'protocol',
                    'bytes',
                    'packets',
                    'scenario',
                ]
            ].head(20)
            st.dataframe(events_df, hide_index=True, use_container_width=True)
        else:
            st.info('Нет сетевых событий')

    st.subheader('Активы кластера')
    if assets:
        cols = st.columns(3)
        for idx, asset in enumerate(assets):
            with cols[idx % 3]:
                st.markdown(f"**{asset['name']}**")
                st.caption(f"Тип: {asset['asset_type']}")
                st.write(f"Критичность: `{asset['criticality']}`")
                st.write(f"Ущерб: `{asset['damage_value']}`")
                st.write(f"Допустимый риск: `{asset['acceptable_risk']}`")
                detail = asset_breakdown_by_id.get(int(asset['id']))
                if detail:
                    st.write(f"Текущий риск актива: `{float(detail['asset_risk']):.2f}`")
                    st.write(f"Статус актива: `{detail['status_color']}`")

    st.subheader('Риск по активам')
    if asset_breakdown:
        asset_df = pd.DataFrame(asset_breakdown)
        asset_df = asset_df.sort_values('asset_risk', ascending=False)
        st.caption('Формула: asset_risk = P_attack * damage_value * criticality')

        st.dataframe(
            asset_df[
                [
                    'asset_name',
                    'asset_type',
                    'asset_risk',
                    'weighted_damage',
                    'attack_probability',
                    'acceptable_risk',
                    'risk_ratio',
                    'status_color',
                ]
            ],
            hide_index=True,
            use_container_width=True,
        )

        fig_asset = px.bar(
            asset_df,
            x='asset_name',
            y='asset_risk',
            color='status_color',
            title='Текущий риск по активам',
            hover_data=['weighted_damage', 'attack_probability', 'acceptable_risk', 'risk_ratio'],
        )
        st.plotly_chart(fig_asset, use_container_width=True)

with tab_incidents:
    st.subheader('Активные и исторические инциденты')
    if incidents:
        inc_df = pd.DataFrame(incidents)
        inc_df['window_start'] = pd.to_datetime(inc_df['window_start'])
        inc_df['window_end'] = pd.to_datetime(inc_df['window_end'])
        st.dataframe(
            inc_df[
                ['id', 'detection_type', 'severity', 'confidence', 'source_ip', 'target_ip', 'window_start', 'window_end']
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info('Инцидентов нет')

    st.subheader('Алерты')
    if alerts:
        alerts_df = pd.DataFrame(alerts)
        alerts_df['created_at'] = pd.to_datetime(alerts_df['created_at'])
        st.dataframe(
            alerts_df[['id', 'level', 'message', 'incident_id', 'risk_snapshot_id', 'created_at']],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info('Алертов пока нет')

with tab_defenses:
    st.subheader('Статус функций защиты и вклад в риск')
    if defenses:
        rows = []
        for defense in defenses:
            posterior = None
            if defense.get('calibration'):
                posterior = defense['calibration']['posterior_mean']
            rows.append(
                {
                    'code': defense['code'],
                    'name': defense['name'],
                    'enabled': defense['enabled'],
                    'posterior_p': posterior,
                    'observed_failures': defense.get('calibration', {}).get('observed_failures', 0.0),
                    'event_mapping': ', '.join(defense.get('event_mapping', [])),
                }
            )
        def_df = pd.DataFrame(rows)
        st.dataframe(def_df, use_container_width=True, hide_index=True)

        if current_risk.get('defense_breakdown'):
            breakdown_df = pd.DataFrame(current_risk['defense_breakdown'])
            fig_br = px.bar(
                breakdown_df,
                x='defense_code',
                y='normalized_importance',
                color='attack_risk_delta',
                hover_data=['defense_name', 'success_probability'],
                title='Вклад защит в устойчивость',
            )
            st.plotly_chart(fig_br, use_container_width=True)

with tab_config:
    st.subheader('Конфигурация модели')

    col_cfg1, col_cfg2 = st.columns(2)

    with col_cfg1:
        global_text = st.text_area(
            'global_config (JSON)',
            value=json.dumps(config_payload['global_config'], ensure_ascii=False, indent=2),
            height=380,
        )

    with col_cfg2:
        risk_text = st.text_area(
            'risk_model (JSON)',
            value=json.dumps(config_payload['risk_model'], ensure_ascii=False, indent=2),
            height=380,
        )

    if st.button('Сохранить конфигурацию', type='primary'):
        try:
            updated = api_put(
                '/config',
                {
                    'global_config': json.loads(global_text),
                    'risk_model': json.loads(risk_text),
                },
            )
            st.success('Конфигурация сохранена')
            bump_refresh_token()
            st.json(updated)
        except Exception as exc:  # pragma: no cover - UI execution path
            st.error(f'Не удалось сохранить конфиг: {exc}')

st.caption(f'Обновлено: {datetime.utcnow().isoformat()}Z')
