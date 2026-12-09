# ProxyHunter developer tasks. On Windows use `python main.py ...` / `python -m pytest` directly
# or run make from Git Bash / WSL.

PYTHON ?= python
PIP ?= $(PYTHON) -m pip

.DEFAULT_GOAL := help
.PHONY: help install dev lock lint format typecheck test test-unit test-integration interop coverage \
        collect test-proxies publish run stats sources serve prune docker-build docker-up docker-down clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

install: ## Install pinned runtime dependencies and the package
	$(PIP) install --require-hashes -r requirements.txt
	$(PIP) install --no-deps -e .

dev: ## Install development dependencies
	$(PIP) install --require-hashes -r requirements-dev.txt
	$(PIP) install --no-deps -e .

lock: ## Re-generate pinned requirement files (requires uv)
	uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes -o requirements.txt
	uv pip compile pyproject.toml --universal --python-version 3.12 --generate-hashes --extra dev -o requirements-dev.txt

lint: ## Ruff lint + format check + mypy
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .
	$(PYTHON) -m mypy

format: ## Auto-format and fix lint issues
	$(PYTHON) -m ruff format .
	$(PYTHON) -m ruff check --fix .

typecheck: ## mypy only
	$(PYTHON) -m mypy

test: ## Unit + integration tests
	$(PYTHON) -m pytest -m "not interop and not network"

test-unit: ## Unit tests only
	$(PYTHON) -m pytest tests/unit

test-integration: ## Integration tests (local servers)
	$(PYTHON) -m pytest tests/integration

interop: ## Interop tests against Xray-core (set PROXYHUNTER_XRAY_BIN)
	$(PYTHON) -m pytest tests/interop -m interop -v

coverage: ## Tests with coverage report
	$(PYTHON) -m pytest -m "not interop and not network" --cov=proxyhunter --cov-report=term-missing --cov-report=html

collect: ## Collect from enabled sources
	$(PYTHON) main.py collect

test-proxies: ## Validate and test stored configurations
	$(PYTHON) main.py test

publish: ## Write result files
	$(PYTHON) main.py publish

run: ## Collect + test + publish
	$(PYTHON) main.py run

stats: ## Show statistics
	$(PYTHON) main.py stats

sources: ## Show source reliability
	$(PYTHON) main.py sources

serve: ## Run the API and dashboard on http://127.0.0.1:8000
	$(PYTHON) main.py serve

prune: ## Apply retention rules
	$(PYTHON) main.py prune

docker-build: ## Build the Docker image
	docker build -t proxyhunter:latest .

docker-up: ## Start api + worker with docker compose
	docker compose up -d --build

docker-down: ## Stop docker compose services
	docker compose down

clean: ## Remove caches and build artefacts
	rm -rf build dist *.egg-info .pytest_cache .mypy_cache .ruff_cache .coverage htmlcov
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
