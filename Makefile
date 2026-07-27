SHELL := /bin/sh
.DEFAULT_GOAL := check

export COMPOSE_PROJECT_NAME ?= rehearsal

UV ?= uv
PYTHON_VERSION ?= 3.11
DATAHUB_CLI_VERSION ?= 1.6.0.15
DATAHUB_OSS_VERSION ?= v1.6.0
UI_DIST := ui/dist
PACKAGE_UI_DIST := src/rehearsal/ui_dist
LIVE_DOCUMENT_ENV := SAVE_DOCUMENT_RESTRICT_UPDATES="$${SAVE_DOCUMENT_RESTRICT_UPDATES:-false}"

.PHONY: api-fixture api-live build check client-fixture client-live datahub-demo datahub-down datahub-up demo format install lint live-demo package-ui release-check smoke test typecheck ui-build ui-dev ui-install ui-preview

install:
	$(UV) sync --locked --extra api --extra datahub --group dev

format:
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

lint:
	$(UV) run ruff format --check .
	$(UV) run ruff check .

typecheck:
	$(UV) run mypy src

test:
	$(UV) run pytest --cov=rehearsal --cov-report=term-missing

build: package-ui
	$(UV) build

check: lint typecheck test build

smoke:
	$(UV) run rehearsal demo --output /tmp/rehearsal-packet

release-check: check smoke

demo:
	$(UV) run rehearsal demo --output examples/customer-id-rename

live-demo:
	$(LIVE_DOCUMENT_ENV) $(UV) run rehearsal compile demo/rehearsal/change-request.yaml \
		--output examples/customer-id-rename-live \
		--approve urn:li:corpuser:customer-data-owner \
		--write-back

api-fixture:
	$(UV) run rehearsal serve --mode fixture

api-live:
	$(LIVE_DOCUMENT_ENV) $(UV) run rehearsal serve --mode live

client-fixture: package-ui
	$(UV) run rehearsal serve --mode fixture

client-live: package-ui
	$(LIVE_DOCUMENT_ENV) $(UV) run rehearsal serve --mode live

ui-install:
	cd ui && npm ci

ui-build: ui-install
	cd ui && npm run build

package-ui: ui-build
	rm -rf $(PACKAGE_UI_DIST)
	mkdir -p $(PACKAGE_UI_DIST)
	cp -R $(UI_DIST)/. $(PACKAGE_UI_DIST)/
	test -f $(PACKAGE_UI_DIST)/index.html

ui-dev: ui-install
	cd ui && npm run dev -- --strictPort

ui-preview: ui-build
	cd ui && npm run preview -- --strictPort

datahub-demo:
	$(UV) run python scripts/load_rehearsal_demo.py

datahub-up:
	$(UV) tool run --python $(PYTHON_VERSION) \
		--from acryl-datahub==$(DATAHUB_CLI_VERSION) \
		datahub docker quickstart --version $(DATAHUB_OSS_VERSION)

datahub-down:
	$(UV) tool run --python $(PYTHON_VERSION) \
		--from acryl-datahub==$(DATAHUB_CLI_VERSION) \
		datahub docker quickstart --stop
