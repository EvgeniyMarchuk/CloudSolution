# Cloud Risk Monitor (MVP Prototype)

Рабочий облачный прототип мониторинга университетского кластера, который:
- принимает сетевые события (JSON/CSV/PCAP/симулятор),
- извлекает признаки трафика,
- детектирует подозрительную активность по правилам,
- оценивает риск через логико-вероятностную модель,
- показывает статус в веб-панели.

Проект честно позиционируется как **MVP-прототип**, а не production SIEM/IDS.

Подробный документ для демонстрации и ответов на вопросы:
- `docs/SYSTEM_EXPLAINER_RU.md`

## 1) Состав monorepo

- `backend/` — FastAPI API + аналитика + логико-вероятностный движок + worker
- `frontend/` — Streamlit monitoring UI
- `config/default_config.yaml` — дефолтные пороги и логическая структура
- `docker-compose.yml` — запуск всего стека

## 2) Архитектура

```text
                  +------------------+
                  |  Streamlit UI    |
                  |  (frontend:8501) |
                  +---------+--------+
                            |
                            v
+-----------------+   REST API    +----------------------------+
| Traffic Import  +-------------->+ FastAPI backend (8000)     |
| JSON/CSV/PCAP   |               | - assets/events/config     |
+-----------------+               | - detector (rules)         |
                                  | - LP risk engine           |
+-----------------+               | - simulation endpoint      |
| Traffic Simulator+------------->| - recalculate endpoint     |
| normal/scan/... |               +-------------+--------------+
+-----------------+                             |
                                                |
                          +---------------------+---------------------+
                          |                                           |
                          v                                           v
                 +-------------------+                        +------------------+
                 | PostgreSQL        |                        | Worker (loop)    |
                 | events/incidents/ |<----------------------+ periodic recalc   |
                 | defenses/risk     |                        | + alerts          |
                 +-------------------+                        +------------------+
```

## 3) Математическая основа

### 3.1 Логико-вероятностная модель

Для каждой функции защиты `j`:
- `X_j ∈ {0,1}` — 1 означает, что функция защиты успешно сработала;
- `P_j = P(X_j = 1)`;
- `Q_j = 1 - P_j`.

Защищенность объекта задается логической структурой (AND/OR-граф) в `risk_model.logical_structure`.

### 3.2 B-полином и структурная вероятность

Пусть `f(X)` — булева функция успеха защиты объекта.
Тогда вероятность защищенности вычисляется как:

`P_protect = E[f(X)]`.

Реализованы два эквивалентных вычисления:
1. **структурное суммирование** по всем состояниям `X`;
2. **B-полином** (многочлен по вероятностям `P_j`) через коэффициенты Мёбиуса.

### 3.3 Градации функций защиты

Каждая функция защиты `j` имеет несовместимые градации `r` с параметрами:
- `π_jr` — вес (вероятность выбора/наличия градации),
- `P_jr` — вероятность успешного срабатывания градации.

Эффективная вероятность функции:

`P_j(base) = Σ_r π_jr * P_jr`, `Σ_r π_jr = 1`.

### 3.4 Байесовская калибровка

Для каждой функции поддерживается Beta-состояние:
- prior `Beta(α, β)` и posterior после наблюдений,
- обновление: `α' = α + successes`, `β' = β + failures`,
- текущая оценка: `P_j = α' / (α' + β')`.

Наблюдения формируются из инцидентов (failures) и benign-трафика (successes).

### 3.5 Риск, условие достижимости и запас устойчивости

- `P_attack = 1 - P_protect`
- `risk = P_attack * damage`

Условие достижимости допустимого уровня:

`P_protect >= 1 - P_attack_acceptable`.

Запас устойчивости:

`reserve = P_protect - (1 - P_attack_acceptable)`.

Если `reserve < 0`, формируется красный статус и критический alert.

## 4) Поддерживаемые сценарии детекции

Детектор покрывает минимум:
- `port_scan`
- `brute_force`
- `ddos_syn_flood`
- `dns_anomaly`
- `internal_anomaly`
- `lateral_movement`
- `exfiltration`

Используемые признаки включают:
- packets/bytes/window, avg packet size, duration,
- new connection rate,
- SYN/ACK/RST ratios,
- failed connections,
- port distribution + entropy,
- unique src/dst,
- DNS/HTTP/SSH/RDP spikes,
- repeating requests,
- outbound/internal bytes,
- entropy-score anomaly.

Важно: в текущей версии детектор анализирует каждый импортированный/симулированный батч отдельно, чтобы прошлые запуски не искажали результаты нового прогона.

## 5) API

Минимальные endpoint’ы:
- `GET /health`
- `GET /assets`
- `POST /assets`
- `GET /events`
- `POST /events/import`
- `GET /risk/current`
- `GET /risk/history`
- `GET /alerts`
- `GET /config`
- `PUT /config`
- `POST /simulate/{scenario}`
- `POST /recalculate`
- `GET /defenses`
- `PUT /defenses`

## 6) Схема данных

Основные таблицы:
- `assets`
- `network_events`
- `incidents`
- `alerts`
- `defense_functions`
- `defense_levels`
- `defense_calibrations`
- `risk_snapshots`
- `config_entries`

Миграции: Alembic (`backend/alembic/versions/0001_initial.py`).
Добавлены индексы по временным и поисковым полям (`timestamp`, `window_end`, `level`, `status_color`).

## 7) Локальный запуск

### Требования
- Python 3.11+
- PostgreSQL 14+

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# при необходимости поправьте DATABASE_URL
alembic upgrade head
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Worker

```bash
cd backend
source .venv/bin/activate
python -m app.worker.main
```

### Frontend

```bash
cd frontend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
API_BASE_URL=http://localhost:8000 streamlit run app.py
```

## 8) Запуск через Docker Compose

```bash
docker compose up --build
```

- Backend API: `http://localhost:8000/docs`
- Frontend UI: `http://localhost:8501`

## 9) Демонстрация

В UI (левая панель) нажмите сценарии:
- `Нормальная нагрузка`
- `Порт-сканирование`
- `Brute force`
- `DDoS-всплеск`
- `Смешанный сценарий`

Или через API:

```bash
curl -X POST http://localhost:8000/simulate/normal
curl -X POST http://localhost:8000/simulate/port_scan
curl -X POST http://localhost:8000/simulate/brute_force
curl -X POST http://localhost:8000/simulate/ddos
curl -X POST http://localhost:8000/simulate/mixed
```

После каждого запуска меняются:
- текущий риск,
- список инцидентов,
- алерты,
- вклад защит в итоговую устойчивость.

## 10) Тесты

```bash
cd backend
pytest -q
```

Покрыто:
- unit: логико-вероятностный движок,
- unit: Bayesian update,
- unit: правила детектора,
- API smoke/integration,
- интеграционный сценарий симуляции.

## 11) Что является MVP в этой версии

Сделано полноценно:
- запускаемый backend/frontend/worker,
- хранение в PostgreSQL,
- настройка логической структуры в JSON,
- 10 функций защиты с градациями,
- B-полином + структурная вероятность,
- Bayes-калибровка,
- risk/reachability/reserve/alerts,
- симулятор сценариев,
- Docker Compose + тесты.

Ограничения MVP:
- rule-based detector вместо production IDS/ML,
- независимость защит в вероятностной части (без явной корреляционной модели),
- базовая эвристика калибровки наблюдений,
- PCAP-парсинг упрощенный (packet-to-event),
- нет multi-tenant RBAC и enterprise hardening.

Параметры Bayesian-калибровки (в `global_config.bayesian`):
- `decay_factor` — коэффициент забывания прошлых наблюдений,
- `benign_weight` — вклад benign-трафика в успех защит,
- `impacted_success_discount` — снижение benign-вклада для защит, связанных с инцидентом,
- `failure_weight` — вес неуспехов (инцидентов) в posterior-обновлении.
