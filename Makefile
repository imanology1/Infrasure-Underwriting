.PHONY: up down logs seed reset test backend frontend help

## ——— Docker Compose (recommended) ———

up: ## Start all services (Postgres, Redis, Backend, Frontend)
	docker compose up --build -d
	@echo ""
	@echo "  Frontend:  http://localhost:3000"
	@echo "  Backend:   http://localhost:8000"
	@echo "  API Docs:  http://localhost:8000/docs"
	@echo ""
	@echo "  Login:     admin@infrasure.local / admin123"

down: ## Stop all services
	docker compose down

logs: ## Tail logs from all services
	docker compose logs -f

seed: ## Re-run the database seed (inside backend container)
	docker compose exec backend python seed.py

reset: ## Drop all tables, recreate, and re-seed
	docker compose exec backend python seed.py --reset

## ——— Bare-metal (no Docker) ———

backend: ## Run backend locally (requires Postgres + Redis running)
	cd backend && pip install -r requirements.txt && python seed.py && uvicorn app.main:app --reload --port 8000

frontend: ## Run frontend locally (requires Node.js)
	cd frontend && npm install && npm run dev

## ——— Testing ———

test: ## Run all backend tests
	cd backend && python -m pytest tests/ -v

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?##' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

.DEFAULT_GOAL := help
