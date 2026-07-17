SHELL := /bin/sh

.PHONY: setup dev build test lint format migrate seed reset-db logs down

setup:
	cd apps/frontend && npm install
	cd apps/backend && python -m pip install -e ".[dev]"

dev:
	docker compose up --build

build:
	docker compose build

test:
	cd apps/backend && pytest
	cd apps/frontend && npm test

lint:
	cd apps/backend && ruff check app tests
	cd apps/frontend && npm run lint

format:
	cd apps/backend && black app tests

migrate:
	@echo "El MVP crea el esquema en startup; Alembic queda como mejora planificada."

seed:
	cd apps/backend && python -c "from app.db.session import SessionLocal; from app.db.seed import seed_demo; db=SessionLocal(); seed_demo(db); db.close()"

reset-db:
	docker compose down -v
	docker compose up --build

logs:
	docker compose logs -f

down:
	docker compose down

