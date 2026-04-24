.PHONY: backend frontend worker test up down

backend:
	cd backend && uvicorn app.main:app --reload --host 0.0.0.0 --port 8000

worker:
	cd backend && python -m app.worker.main

frontend:
	cd frontend && API_BASE_URL=http://localhost:8000 streamlit run app.py

test:
	cd backend && pytest -q

up:
	docker compose up --build

down:
	docker compose down -v
