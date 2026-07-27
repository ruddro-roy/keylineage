SHELL := /bin/sh
.DEFAULT_GOAL := check

export COMPOSE_PROJECT_NAME ?= keylineage

UV ?= uv
PYTHON_VERSION ?= 3.11
DATAHUB_CLI_VERSION ?= 1.6.0.15
DATAHUB_OSS_VERSION ?= v1.6.0

.PHONY: check datahub-demo datahub-down datahub-up demo-plan demo-run demo-setup format install lint test typecheck

install:
	$(UV) sync --all-extras --group dev

format:
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

lint:
	$(UV) run ruff format --check .
	$(UV) run ruff check .

typecheck:
	$(UV) run mypy src

test:
	$(UV) run pytest --cov=keylineage --cov-report=term-missing

check: lint typecheck test

demo-setup:
	$(UV) run python scripts/setup_demo.py

demo-plan: demo-setup
	$(UV) run keylineage demo offboarding

demo-run:
	$(UV) run keylineage demo offboarding --approve

datahub-demo:
	$(UV) run python scripts/load_datahub_demo.py

datahub-up:
	$(UV) tool run --python $(PYTHON_VERSION) \
		--from acryl-datahub==$(DATAHUB_CLI_VERSION) \
		datahub docker quickstart --version $(DATAHUB_OSS_VERSION)

datahub-down:
	$(UV) tool run --python $(PYTHON_VERSION) \
		--from acryl-datahub==$(DATAHUB_CLI_VERSION) \
		datahub docker quickstart --stop
