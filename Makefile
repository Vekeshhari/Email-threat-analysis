# Common tasks. Run `make help` for the list.
PYTHON ?= python
PIP    ?= pip

.PHONY: help install test lint run db-init import-legacy mail-demo up down logs clean

help:  ## show available targets
	@grep -E '^[a-z-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

install:  ## install runtime and dev dependencies
	$(PIP) install -r requirements-dev.txt

test:  ## run the full test suite (integration tests need MySQL)
	FLASK_CONFIG=testing $(PYTHON) -m pytest

lint:  ## static analysis
	$(PYTHON) -m pyflakes app config.py run.py scripts tests

run:  ## start the development server
	FLASK_CONFIG=development $(PYTHON) run.py

db-init:  ## create the database and apply migrations
	$(PYTHON) scripts/init_db.py

import-legacy:  ## import legacy rows: make import-legacy USER_ID=1 LEGACY_DB=email_spoof1
	$(PYTHON) scripts/import_legacy.py --user-id $(USER_ID) --legacy-database $(LEGACY_DB)

mail-demo:  ## send sample emails into MailHog
	$(PYTHON) scripts/send_test_emails.py

up:  ## build and start the Docker stack
	docker compose up --build -d

down:  ## stop the Docker stack
	docker compose down

logs:  ## follow application logs
	docker compose logs -f app

clean:  ## remove caches and build artefacts
	find . -name "__pycache__" -type d -prune -exec rm -rf {} +
	rm -rf .pytest_cache
