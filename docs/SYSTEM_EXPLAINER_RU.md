# Cloud Risk Monitor: Подробное объяснение работы прототипа

Этот документ нужен для защиты/демонстрации проекта и ответов на вопросы:
- что система делает,
- какие атаки моделирует,
- как именно моделирует,
- что происходит при нажатии каждой кнопки,
- какая математика за этим стоит (логико-вероятностный подход, B-полином, Bayesian update).

---

## 1. Что делает проект

`Cloud Risk Monitor` — это MVP-прототип мониторинга университетского кластера.

Он выполняет цепочку:
1. Принимает или генерирует сетевые события.
2. Вычисляет признаки трафика в окне наблюдения.
3. Детектирует подозрительные сценарии (правила/эвристики).
4. Обновляет вероятности эффективности защит (Bayesian калибровка).
5. Считает общий риск по логико-вероятностной модели.
6. Показывает метрики, инциденты, алерты и вклад защит в UI.

---

## 2. Что есть изначально (после старта)

На старте backend выполняет инициализацию:
- создает таблицы,
- добавляет дефолтный конфиг,
- добавляет дефолтные активы,
- добавляет 10 функций защиты с градациями,
- создает начальные Beta-параметры калибровки.

Код:
- `startup`: `backend/app/main.py`
- сидирование: `backend/app/services/bootstrap.py`
- дефолты: `backend/app/core/defaults.py`

### 2.1 Дефолтные сущности

Есть 3 важных набора:
1. `global_config`:
- пороги детектора,
- допустимая вероятность атаки (`acceptable_attack_probability`),
- параметры Bayesian (`decay_factor`, `benign_weight`, ...).

2. `risk_model.logical_structure`:
- логическая структура защиты (AND из 5 OR-блоков).

3. `assets`:
- активы кластера (portal, LMS, auth, storage, dns, api, core),
- поля `criticality`, `damage_value`, `acceptable_risk`.

---

## 3. Архитектура и поток данных

## 3.1 Сервисы

- `backend` (FastAPI): API + детектор + риск-движок.
- `worker`: периодический пересчет риска.
- `db` (PostgreSQL): хранение событий/инцидентов/снапшотов.
- `frontend` (Streamlit): dashboard и управление.

Docker-compose: `docker-compose.yml`.

## 3.2 Схема пайплайна

```text
UI button / API import
   -> /simulate/{scenario} or /events/import
   -> EventPipeline.ingest_events
   -> save NetworkEvent
   -> TrafficRuleDetector.detect (по текущему батчу)
   -> save Incident + Alert
   -> Bayesian update DefenseCalibration
   -> RiskService.recalculate
   -> save RiskSnapshot
   -> UI читает /risk/current, /risk/history, /events, /alerts
```

Важно: детекция сейчас идет по текущему батчу, а не по смешанному окну из старых запусков.

---

## 4. Какие сценарии моделируются и как именно

Реализация: `backend/app/services/simulator.py`.

## 4.1 Нормальная нагрузка (`normal`)

Модель:
- внутренний источник -> внутреннее назначение,
- сервис выбирается из `portal/lms/auth/files/dns/api`,
- умеренный объем `packets`/`bytes`,
- `syn=1`, `ack=1`, `rst=0`,
- низкая вероятность ошибки соединения (`~1%`),
- почти уникальные сигнатуры запросов,
- низкая энтропия (`~1.0..2.1`).

Интуитивно: это «здоровый» профиль трафика.

## 4.2 Порт-сканирование (`port_scan`)

Поверх normal добавляется поток скана:
- внешний атакующий IP,
- один внутренний target,
- перебор портов `1..120` по циклу,
- короткие сессии,
- `syn=1`, `ack=0`, `failed_connections=1`.

Интуитивно: много разных destination_port от одного источника.

## 4.3 Brute force (`brute_force`)

Поверх normal добавляется auth-атака:
- несколько внешних источников (`k=5`),
- один target,
- порт `389` (`auth`),
- много попыток,
- высокая доля неуспехов (`failed_connections=1`).

Интуитивно: повторяющиеся попытки входа с ошибками.

## 4.4 DDoS-всплеск (`ddos`)

Поверх normal добавляется SYN flood-профиль:
- много внешних источников (`k=40`),
- один target,
- высокий packet rate,
- `syn_count ~ packets`, `ack` низкий,
- частые неуспехи соединений.

Интуитивно: массовый всплеск запросов с характером полуоткрытых соединений.

## 4.5 Смешанный (`mixed`)

Комбинирует:
- normal,
- port_scan,
- brute_force,
- ddos,
- + exfiltration-подобный хвост:
  - внутренний источник -> внешний адрес,
  - большой объем bytes/packet,
  - повышенная энтропия.

Интуитивно: «сложный инцидент» с несколькими техниками атаки одновременно.

---

## 5. Как работает детектор (правила и признаки)

Реализация: `backend/app/services/detector.py`.

## 5.1 Извлекаемые признаки

Основные признаки:
- `packet_count`, `byte_count`, `avg_packet_size`,
- `avg_flow_duration`, `new_connection_rate`,
- `syn_ratio`, `ack_ratio`, `rst_ratio`,
- `failed_connections`,
- `port_entropy`,
- `unique_sources`, `unique_destinations`,
- `dns/http/ssh/rdp spike`,
- `repeat_ratio`,
- `outbound_bytes`, `internal_bytes`, `entropy_avg`,
- `packet_rate`.

## 5.2 Правила детекции

Пороговые значения берутся из `global_config.detector_thresholds`.

### Port scan

Сигнал, если выполнено:
- `distinct_ports >= port_scan_ports` ИЛИ
- `failed_connections >= port_scan_failed_connections`.

Confidence:
`0.55 * (distinct_ports / threshold_ports) + 0.45 * (failed / threshold_failed)`.

### Brute force

Сигнал, если одновременно:
- `failures >= bruteforce_failures`,
- `attempts >= bruteforce_attempts`.

Confidence:
`0.5 * (failures / thr_failures) + 0.5 * (attempts / thr_attempts)`.

### DDoS (SYN flood)

Сигнал, если одновременно:
- `packet_rate >= ddos_packet_rate`,
- `syn_ratio >= ddos_syn_ratio`,
- `unique_sources >= 15`.

Confidence — взвешенная комбинация rate/syn/unique_sources.

### DNS anomaly

Используется схема `2 из 3` сигналов:
- `dns_spike >= threshold`,
- `dns entropy >= threshold`,
- `repeat_ratio >= 0.3`.

### Internal anomaly

Сначала нужен высокий объем у одного внутреннего источника:
- `source_bytes >= internal_anomaly_bytes`.

Дополнительно хотя бы одно:
- высокая энтропия,
- широкий охват хостов,
- всплеск неуспехов.

### Lateral movement

Смотрит внутренний east-west трафик по lateral-портам (22/139/445/3389/5985).

Сигнал, если:
- много уникальных внутренних целей,
- или высокий уровень неуспехов.

### Exfiltration

Смотрит внутренний -> внешний трафик.

Сигнал, если выражен хотя бы один фактор:
- большой outbound volume,
- высокая энтропия,
- большой средний пакет.

## 5.3 Severity

- `critical`: confidence >= 0.75
- `warning`: confidence >= 0.45
- `info`: иначе

---

## 6. Связь инцидентов с защитами

Для каждого типа атаки задана карта затрагиваемых функций защиты (`DEFAULT_DEFENSE_MAP`):
- `port_scan` -> `fw`, `ids_ips`, `segmentation`
- `brute_force` -> `auth_hardening`, `rate_limit`, `anomaly_monitor`
- `ddos_syn_flood` -> `fw`, `rate_limit`, `backup_ir`
- `dns_anomaly` -> `dns_protection`, `anomaly_monitor`, `dlp`
- `internal_anomaly` -> `endpoint_edr`, `anomaly_monitor`, `segmentation`
- `lateral_movement` -> `segmentation`, `endpoint_edr`, `auth_hardening`
- `exfiltration` -> `dlp`, `dns_protection`, `backup_ir`

Эти связи влияют на Bayesian-калибровку и, через нее, на итоговый риск.

---

## 7. Bayesian калибровка вероятностей защит

Реализация: `backend/app/services/defense_service.py`.

## 7.1 Базовая вероятность защиты

Для каждой функции защиты `j` есть градации `r`:
- вес `w_jr`,
- вероятность успеха `p_jr`.

Базовая вероятность:

`p_j(base) = sum_r (w_jr * p_jr) / sum_r w_jr`.

## 7.2 Prior

Из `p_j(base)` и `prior_strength = k`:

`alpha_0 = p_j(base) * k`
`beta_0 = (1 - p_j(base)) * k`

## 7.3 Обновление по наблюдениям

Для каждого пересчета:
- `failures_by_defense` = сумма confidence инцидентов, связанных с защитой,
- `successes` = `benign_events_count * benign_weight` (с дисконтом для затронутых защит).

Есть forgetting:

`alpha_retained = alpha_0 + decay * max(0, alpha_prev - alpha_0)`
`beta_retained  = beta_0  + decay * max(0, beta_prev  - beta_0)`

Потом обновление:

`alpha_new = alpha_retained + successes`
`beta_new  = beta_retained  + failures * failure_weight`

Итоговая вероятность защиты:

`P_j = alpha_new / (alpha_new + beta_new)`.

Параметры (`global_config.bayesian`):
- `decay_factor`
- `benign_weight`
- `impacted_success_discount`
- `failure_weight`

---

## 8. Логико-вероятностная модель и B-полином

Реализация: `backend/app/services/risk_engine.py`.

## 8.1 Логическая часть

Задается структурой `risk_model.logical_structure` (JSON):
- листья: конкретные защиты,
- узлы: `AND`/`OR`.

Интерпретация:
- `X_j = 1` — защита `j` успешно сработала,
- `P_j = P(X_j = 1)`,
- `Q_j = 1 - P_j`.

## 8.2 Вероятностная часть

Считается двумя способами:
1. через B-полином (коэффициенты Мёбиуса),
2. через структурное суммирование по всем состояниям.

Для стабильности берется среднее этих двух оценок:

`P_protect = 0.5 * (P_B_poly + P_structural)`.

Далее:

`P_attack = 1 - P_protect`

`risk = P_attack * expected_damage`

`reserve = P_protect - (1 - acceptable_attack_probability)`

Цвет:
- `red`, если `reserve < 0`
- `yellow`, если `0 <= reserve < 0.05`
- `green`, если `reserve >= 0.05`

## 8.3 Вклад защит

Для каждой защиты считаем, насколько вырастет `P_attack`, если ее «обнулить» (`P_j=0`).
Это дает `attack_risk_delta` и нормированную важность защиты.

---

## 9. Как считается ущерб и риск по активам

Реализация: `backend/app/services/risk_service.py`.

## 9.1 Общий ожидаемый ущерб

`expected_damage = sum_i(damage_value_i * criticality_i)`.

## 9.2 Общий риск

`risk_value = P_attack * expected_damage`.

## 9.3 Риск по каждому активу

Теперь сохраняется `asset_breakdown`:

`asset_risk_i = P_attack * damage_value_i * criticality_i`

Дополнительно:
- `risk_ratio_i = P_attack / acceptable_risk_i`
- цвет актива по `risk_ratio_i`:
  - `red`: >= 1.0
  - `yellow`: >= 0.75
  - `green`: < 0.75

---

## 10. Что происходит при нажатии кнопок в UI

Реализация кнопок: `frontend/app.py`.

## 10.1 Обновить данные

Концептуально:
- просит backend пересчитать риск,
- перезапрашивает все панели.

Технически:
- `POST /recalculate`
- увеличивается `refresh_token`
- `st.rerun()`

## 10.2 Пересчитать риск

Концептуально:
- пересчитывает риск без нового трафика.

Технически:
- `POST /recalculate`
- обновление UI.

## 10.3 Нормальная нагрузка / Порт-сканирование / Brute force / DDoS / Смешанный

Концептуально:
- генерируется батч синтетических событий выбранного типа,
- батч проходит весь пайплайн детекции и риска,
- UI показывает новые incident/alert/risk.

Технически:
- `POST /simulate/{scenario}`
- внутри: генератор + `EventPipeline.ingest_events`.

## 10.4 Сохранить конфигурацию

Концептуально:
- применяет новые пороги, структуру ЛВ-модели и параметры калибровки.

Технически:
- `PUT /config`.

---

## 11. Как отвечать на вопрос «что математически происходит при нажатии кнопки»

Шаблон ответа:
1. Кнопка генерирует/импортирует события.
2. События детектируются правилами -> формируются инциденты.
3. Инциденты обновляют апостериорные `P_j` защит через Beta-модель.
4. По новым `P_j` пересчитывается `P_protect` логико-вероятностной функцией (B-полином + структурная вероятность).
5. Получаем `P_attack`, `risk`, `reserve`.
6. Риск декомпозируется по защитам и активам.

---

## 12. Как интерпретировать графики и таблицы

- `Текущий риск` — текущая цена риска (`risk_value`).
- `P(успешной атаки)` — вероятность преодоления защит.
- `P(успешной защиты)` — вероятность успешного противодействия.
- `Запас устойчивости` — расстояние до допустимого уровня.

На графике `Риск во времени`:
- `risk_value`, `attack_probability`, `protection_probability` по snapshots.

В блоке `Риск по активам`:
- видно, какие активы формируют наибольшую долю текущего риска.

---

## 13. Практический сценарий демонстрации (короткий)

1. Нажать `Пересчитать риск`.
2. Запустить `Нормальная нагрузка` 1-2 раза.
3. Показать, что инцидентов мало/нет, риск стабилизируется или снижается.
4. Запустить `Порт-сканирование`.
5. Показать новые инциденты (`port_scan`), рост давления на сетевые защиты.
6. Запустить `Brute force`.
7. Показать влияние на `auth_hardening/rate_limit`.
8. Запустить `DDoS-всплеск` или `Смешанный`.
9. Показать рост `P_attack`, `risk_value`, и какие активы стали «дороже» по риску.

---

## 14. Что это моделирует, а что нет

Это MVP-прототип:
- есть рабочая архитектура, события, детекция, риск, UI,
- есть формализованная логико-вероятностная математика,
- есть Bayesian-подстройка по наблюдениям.

Ограничения:
- rule-based IDS вместо production NDR/SIEM,
- нет полной корреляции событий и сложных kill-chain графов,
- per-asset риск строится на общем `P_attack` (без отдельного `P_attack_i`),
- упрощенная калибровка и симуляция трафика.

---

## 15. Быстрые ответы на частые вопросы

### Почему риск не ноль даже на старте?
Потому что `P_j < 1` для защит, значит `P_attack > 0`, а `risk = P_attack * damage`.

### Почему риск может расти после атакующих сценариев?
Потому что инциденты увеличивают `failures` в Bayesian-калибровке, что снижает `P_j` у затронутых защит.

### Почему `normal` может снижать риск?
Потому что дает benign-наблюдения (successes), повышающие posterior некоторых защит, плюс работает forgetting.

### Где меняются пороги и логика?
Во вкладке `Конфигурация` (JSON `global_config` и `risk_model`).

